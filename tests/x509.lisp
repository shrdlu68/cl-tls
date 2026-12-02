;;; Certificate decoding and path validation, against the PKI in fixtures/
;;; (see fixtures/generate.sh)
(in-package :cl-tls/tests)

(def-suite :x509 :in :cl-tls)
(in-suite :x509)

(defun validate (anchors &rest chain)
  "Validate CHAIN (names of fixture certificates, the peer's first) against
ANCHORS; :VALID or :REJECTED"
  (let ((session (make-instance 'tls::client-session)))
    (setf (slot-value session 'tls::ca-certificates) (mapcar #'certificate anchors))
    (if (tls::validate session (coerce (mapcar #'certificate chain) 'vector))
	:valid
	:rejected)))

(test key-usage
  "keyUsage bits are read most significant first, as DER encodes them"
  (let ((ca (tls::key-usage (tls::extensions (tls::tbs-certificate (certificate "int")))))
	(signing (tls::key-usage (tls::extensions (tls::tbs-certificate
						   (certificate "no-key-cert-sign"))))))
    (is-true (getf ca :key-cert-sign))
    (is-true (getf ca :crl-sign))
    (is-false (getf ca :digital-signature))
    (is-false (getf ca :encipherment-only))
    (is-true (getf signing :digital-signature))
    (is-false (getf signing :key-cert-sign))))

(test basic-constraints
  (is (equal '(:path-len-constraint 0 :ca t)
	     (tls::basic-constraints (tls::extensions (tls::tbs-certificate
						       (certificate "pathlen0"))))))
  (is-false (getf (tls::basic-constraints (tls::extensions (tls::tbs-certificate
							    (certificate "leaf"))))
		  :ca)))

(test valid-paths
  (is (eql :valid (validate '("root") "leaf" "int")))
  (is (eql :valid (validate '("root") "leaf" "lookalike-3" "evil" "int"))
      "Out of order, with unrelated certificates")
  (is (eql :valid (validate '("root") "leaf-pathlen0" "pathlen0"))
      "pathlen:0 CA issuing the end-entity certificate")
  (is (eql :valid (validate '("int") "leaf" "int"))
      "The intermediate is the trust anchor")
  (is (eql :valid (validate '("root") "root"))
      "The peer's certificate is itself trusted")
  (is (eql :valid (validate '("root") "evil" "int"))))

(test cross-signed-roots
  "new-root-cross has new-root's name and key, but is issued by old-root"
  (is (eql :valid (validate '("new-root") "leaf2" "int2" "new-root-cross"))
      "The path ends at the trusted new-root; the untrusted old-root is not needed")
  (is (eql :valid (validate '("old-root") "leaf2" "int2" "new-root-cross")))
  (is (eql :rejected (validate '("root") "leaf2" "int2" "new-root-cross"))))

(test invalid-paths
  (is (eql :rejected (validate '("root") "leaf")) "Missing intermediate")
  (is (eql :rejected (validate '("root") "victim" "evil" "int"))
      "Issued by a CA:FALSE certificate")
  (is (eql :rejected (validate '("root") "leaf-no-basic-constraints" "no-basic-constraints"))
      "Issuer without basicConstraints")
  (is (eql :rejected (validate '("root") "leaf-no-key-cert-sign" "no-key-cert-sign"))
      "Issuer's keyUsage lacks keyCertSign")
  (is (eql :rejected (validate '("root") "leaf-sub-ca" "sub-ca" "pathlen0"))
      "pathLenConstraint exceeded")
  (is (eql :rejected (validate '("root") "leaf-sha1" "int")) "SHA-1 signature")
  (is (eql :rejected (validate '("root") "leaf-expired-ca" "expired-ca")) "Expired issuer")
  (is (eql :rejected (validate '("root") "leaf-bad-signature" "int")) "Bad signature")
  (is (eql :rejected (validate '("root") "old-root")) "Untrusted self-signed certificate"))

(test look-alike-issuers
  "Eight issuers share the real intermediate's name, with other keys"
  (let ((lookalikes (loop for i from 1 to 8 collect (format nil "lookalike-~D" i))))
    (is (eql :valid (apply #'validate '("root") "leaf" (append lookalikes '("int")))))
    (is (eql :rejected (apply #'validate '("root") "leaf" lookalikes)))))

(test ecdsa-paths
  (is (eql :valid (validate '("ec-root") "ec-leaf" "ec-int"))
      "P-256 leaf, P-256 intermediate signed by a P-384 root with SHA-384")
  (is (eql :valid (validate '("ec-root") "ec-leaf-sha384" "ec-int"))
      "P-256 key signing with SHA-384 (digest truncated)")
  (is (eql :valid (validate '("ec-root") "rsa-leaf-under-ec" "ec-int")) "RSA key under ECDSA")
  (is (eql :valid (validate '("root") "server-ecdsa")) "EC key under RSA")
  (is (eql :rejected (validate '("ec-root") "ec-leaf-bad-signature" "ec-int")))
  (is (eql :rejected (validate '("ec-root") "ec-leaf-zero-signature" "ec-int"))
      "Signature r = s = 0")
  (is (eql :rejected (validate '("root") "ec-leaf" "ec-int")) "Wrong root"))

(test dsa-paths
  (is (eql :valid (validate '("root") "leaf-dsa-ca" "dsa-ca")) "Leaf signed by a DSA CA"))

(test private-keys
  "Keys load in PKCS#8 and SEC1 form (the latter after an EC PARAMETERS
block), and match their certificates"
  (loop for (name curve) in '(("server-ecdsa" :secp256r1) ("client-ecdsa" :secp384r1))
	do (let* ((key (tls::get-private-key (fixture (format nil "~A.key" name))))
		  (pki (tls::subject-pki (tls::tbs-certificate (certificate name))))
		  (public-key (tls::make-ecdsa-public-key
			       (getf (cdr (getf pki :algorithm-identifier)) :named-curve)
			       (getf (getf pki :subject-public-key) :ec-point)))
		  (digest (ironclad:digest-sequence :sha256 (octets 1 2 3))))
	     (is (eql curve (tls::ecdsa-key-curve key)) "~A" name)
	     (is-true (tls::ecdsa-verify public-key digest (tls::ecdsa-sign key digest))
		      "~A: key and certificate do not match" name))))

(test revocation-checking
  "leaf-ocsp names an OCSP responder that cannot be reached"
  (let ((check-ocsp (fdefinition 'tls::check-ocsp)))
    (flet ((validate-with (policy &optional ocsp-result)
	     (let ((tls:*revocation-checking* policy)
		   (tls::*debug-stream* (make-broadcast-stream)))
	       (if ocsp-result
		   (unwind-protect
			(progn (setf (fdefinition 'tls::check-ocsp)
				     (lambda (subject issuer)
				       (declare (ignore subject issuer))
				       ocsp-result))
			       (validate '("root") "leaf-ocsp" "int"))
		     (setf (fdefinition 'tls::check-ocsp) check-ocsp))
		   (validate '("root") "leaf-ocsp" "int")))))
      (is (eql :valid (validate-with :soft-fail)) "Unreachable responder, soft-fail")
      (is (eql :rejected (validate-with :hard-fail)) "Unreachable responder, hard-fail")
      (is (eql :valid (validate-with nil)) "Checking disabled")
      (is (eql :valid (validate-with :soft-fail :good)))
      (is (eql :rejected (validate-with :soft-fail :revoked)))
      (is (eql :valid (validate-with nil :revoked)) "Checking disabled")
      (is (eql :valid (validate-with :soft-fail :unknown)))
      (is (eql :rejected (validate-with :hard-fail :unknown)))
      (is (eql :valid (let ((tls:*revocation-checking* :hard-fail))
			(validate '("root") "leaf" "int")))
	  "No responder URL: accepted even with hard-fail"))))
