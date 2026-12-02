;; Certificate validation and revocation-checking
(in-package :cl-tls)

(defun get-issuer-octets (cert)
  "Get the raw der-encoded contents of the issuer field in the certificate"
  (let* ((certificate (first (asn-sequence-to-indices cert)))
	 (tbs-certificate (asn-sequence-to-indices cert (second certificate)))
	 (issuer (if (= (first (first tbs-certificate)) 0)
		     (fourth tbs-certificate)
		     (third tbs-certificate)))
	 (contents-start (second issuer))
	 (contents-end (third issuer))
	 (length (- contents-start contents-end)))
    (if (<= length 127)
	(subseq cert (- contents-start 2) contents-end)
	(subseq cert (- contents-start 2 (bytes-in-int length)) contents-end))))

(defun get-pubkey-octets (cert)
  "Get the raw der-encoded contents of the public key field in the certificate"
  (let* ((certificate (first (asn-sequence-to-indices cert)))
	 (tbs-certificate (asn-sequence-to-indices cert (second certificate)))
	 (subject-pki (if (= (first (first tbs-certificate)) 0)
			  (seventh tbs-certificate)
			  (sixth tbs-certificate)))
	 (subject-pki-indices (asn-sequence-to-indices cert (second subject-pki)))
	 (subject-public-key (second subject-pki-indices)))
    (subseq cert (1+ (second subject-public-key)) (third subject-public-key))))

(defparameter *revocation-checking* :soft-fail
  "How OCSP is used to check that certificates have not been revoked:
:SOFT-FAIL (the default) rejects a certificate reported revoked and accepts
one whose status cannot be determined: the responder fails or is
unreachable, its response is invalid, or it does not know the certificate.
This is what browsers do. :HARD-FAIL rejects those too. NIL disables the
check. Certificates without an OCSP responder URL are accepted in every
case. OCSP requests need REQUEST-STREAM-TO-ADDRESS to be specialized.")

(defun check-certificate-status (session subject issuer)
  "True unless revocation checking (*REVOCATION-CHECKING*) rejects SUBJECT"
  (declare (ignore session))
  (let ((ocsp-url (getf (authority-information-access
			 (extensions (tbs-certificate subject)))
			:ocsp)))
    (or (null *revocation-checking*)
	(null ocsp-url)
	(let ((status (handler-case (check-ocsp subject issuer)
			(error (e)
			  (format *debug-stream*
				  "~&OCSP check failed (~A): ~A~%"
				  ocsp-url
				  (if (typep e 'ocsp-error) (log-info e) e))
			  :error))))
	  (case status
	    (:good t)
	    (:revoked
	     (format *debug-stream* "~&Certificate revoked (OCSP: ~A)~%" ocsp-url)
	     nil)
	    (otherwise (eql *revocation-checking* :soft-fail)))))))

(defparameter *max-signature-checks* 100
  "Most certificate signatures checked while building one certification
path, which bounds the search through a hostile set of certificates")

(defun certificate-extensions (cert)
  (extensions (tbs-certificate cert)))

(defun ca-certificate-p (cert)
  "True if CERT may issue certificates: basicConstraints cA is set and, if
the keyUsage extension is present, keyCertSign (RFC 5280 4.2.1.9, 4.2.1.3).
Version 1 and 2 certificates, which have neither, are not CAs."
  (let ((extensions (certificate-extensions cert)))
    (and extensions
	 (getf (basic-constraints extensions) :ca)
	 (let ((key-usage (key-usage extensions)))
	   (or (null key-usage)
	       (getf key-usage :key-cert-sign))))))

(defun path-length-ok-p (ca intermediates-below)
  "True if CA's pathLenConstraint allows INTERMEDIATES-BELOW intermediate
certificates between it and the end-entity certificate"
  (let ((constraint (getf (basic-constraints (certificate-extensions ca))
			  :path-len-constraint)))
    (or (null constraint)
	(<= intermediates-below constraint))))

(defun same-public-key-p (cert1 cert2)
  (equalp (subject-pki (tbs-certificate cert1))
	  (subject-pki (tbs-certificate cert2))))

(defun trust-anchor-p (cert trust-anchors)
  "True if CERT is itself trusted: an anchor has its subject and public key"
  (some (lambda (anchor)
	  (and (equal (subject (tbs-certificate anchor))
		      (subject (tbs-certificate cert)))
	       (same-public-key-p anchor cert)))
	trust-anchors))

(defun validate (session chain)
  "Certificate path validation, including status checking.
CHAIN is a vector of certificates, the peer's own first. Build a path from
it to one of the session's CA certificates (the trust anchors), using the
other certificates in CHAIN as candidate intermediates, in any order. The
path ends at the first trusted certificate: one issued by a trust anchor or
that is one. Servers often send a cross-signed copy of their root whose own
issuer is no longer trusted, and this ignores it.

Checked along the path: validity periods, name chaining, key identifiers
(when both are present), signatures, that issuers are CAs (basicConstraints,
keyUsage) and pathLenConstraint, then revocation status via OCSP. Trust
anchors themselves are not checked. Not implemented: name constraints,
certificate policies, and rejection of unknown critical extensions."
  (let ((trust-anchors (slot-value session 'ca-certificates))
	(candidates (coerce (subseq chain 1) 'list))
	(signature-checks 0))
    (labels ((issued-by-p (subject issuer)
	       (let ((authority-key-id
		       (getf (authority-key-identifier (certificate-extensions subject))
			     :key-identifier))
		     (subject-key-id
		       (subject-key-identifier (certificate-extensions issuer))))
		 (and (equal (issuer (tbs-certificate subject))
			     (subject (tbs-certificate issuer)))
		      (or (null authority-key-id)
			  (null subject-key-id)
			  (equalp authority-key-id subject-key-id))
		      (<= (incf signature-checks) *max-signature-checks*)
		      (verify-signature subject issuer))))
	     (find-path (cert intermediates-below used)
	       "A list of (subject . issuer) pairs from CERT up to a trust
anchor, or NIL. INTERMEDIATES-BELOW counts the intermediates from CERT
(inclusive, unless it is the end-entity certificate) down to the end
entity; USED lists the intermediates already on the path."
	       (unless (time-valid-p cert)
		 (return-from find-path nil))
	       ;; Issued by a trust anchor
	       (dolist (anchor trust-anchors)
		 (when (issued-by-p cert anchor)
		   (return-from find-path (list (cons cert anchor)))))
	       ;; Issued by one of the peer's certificates
	       (when (< (length used) *max-certificate-chain-length*)
		 (dolist (ca candidates)
		   (when (and (not (member ca used))
			      (ca-certificate-p ca)
			      (path-length-ok-p ca intermediates-below)
			      (issued-by-p cert ca))
		     (let ((rest (if (trust-anchor-p ca trust-anchors)
				     :anchor
				     (find-path ca (1+ intermediates-below)
						(cons ca used)))))
		       (when rest
			 (return-from find-path
			   (cons (cons cert ca)
				 (if (eql rest :anchor) nil rest)))))))))
	     (find-path-from-leaf ()
	       (let ((leaf (aref chain 0)))
		 (cond ((trust-anchor-p leaf trust-anchors)
			;; The peer's certificate is itself trusted
			(if (time-valid-p leaf) :trusted nil))
		       (t (find-path leaf 0 nil))))))
      (let ((path (handler-case (find-path-from-leaf)
		    ;; Malformed certificate contents
		    (error () nil))))
	(and path
	     (or (eql path :trusted)
		 (every (lambda (link)
			  (check-certificate-status session (car link) (cdr link)))
			path)))))))
