;; TLS 1.3 (RFC 8446): record protection and the handshake, as client and
;; server. Full (EC)DHE handshakes only: no PSK resumption or 0-RTT; session
;; tickets from servers are ignored.
(in-package :cl-tls)

;;; Record protection (RFC 8446 5.2, 5.3)

(defun no-octets ()
  (make-octet-vector :length 0))

(defun tls13-gcm (state sequence-number)
  "AES-GCM for one record: the nonce is the IV XORed with the sequence number"
  (let ((nonce (copy-seq (cs-fixed-iv state)))
	(padded-sequence (integer-to-octets sequence-number 12)))
    (dotimes (i 12)
      (setf (aref nonce i) (logxor (aref nonce i) (aref padded-sequence i))))
    (ironclad:make-authenticated-encryption-mode
     :gcm :cipher-name :aes
	  :key (coerce (cs-key state) '(simple-array (unsigned-byte 8) (*)))
	  :initialization-vector (coerce nonce '(simple-array (unsigned-byte 8) (*))))))

(defun tls13-record-header (length)
  "The additional data: the record header of an application_data record"
  (cat-vectors (make-octet-vector :initial-contents (list +application-data+ 3 3))
	       (integer-to-octets length 2)))

(defun tls13-protect (session content-type content)
  "The encrypted_record carrying CONTENT of CONTENT-TYPE, without padding"
  (with-slots (write-state sequence-number-write) session
    (let* ((inner (cat-vectors content (make-octet-vector :initial-contents (list content-type))))
	   (mode (tls13-gcm write-state sequence-number-write))
	   (ciphertext (ironclad:encrypt-message
			mode (coerce inner '(simple-array (unsigned-byte 8) (*)))
			:associated-data (tls13-record-header
					  (+ (length inner) +aead-tag-length+)))))
      (cat-vectors ciphertext (ironclad:produce-tag mode)))))

(defun tls13-unprotect (session content-type ciphertext)
  "Decrypt a protected record. Returns its content and real content type."
  (flet ((fail (alert why)
	   (error 'exception :log why :alert alert)))
    (unless (= content-type +application-data+)
      (fail :unexpected-message "Unprotected record after the keys changed"))
    (let ((length (length ciphertext)))
      (when (> length (+ (expt 2 14) 256))
	(fail :record-overflow "Protected record too long"))
      (when (< length (1+ +aead-tag-length+))
	(fail :bad-record-mac "Protected record too short"))
      (with-slots (read-state sequence-number-read) session
	(let* ((mode (tls13-gcm read-state sequence-number-read))
	       (inner (ironclad:decrypt-message
		       mode
		       (coerce (subseq ciphertext 0 (- length +aead-tag-length+))
			       '(simple-array (unsigned-byte 8) (*)))
		       :associated-data (tls13-record-header length))))
	  (unless (timing-independent-compare (ironclad:produce-tag mode)
					      (subseq ciphertext (- length +aead-tag-length+)))
	    (fail :bad-record-mac "Bad tag on a protected record"))
	  ;; TLSInnerPlaintext: content, type, zero padding
	  (let ((type-position (position 0 inner :from-end t :test-not #'=)))
	    (unless type-position
	      (fail :unexpected-message "Protected record without a content type"))
	    (when (> type-position (expt 2 14))
	      (fail :record-overflow "Protected record content too long"))
	    (values (subseq inner 0 type-position)
		    (aref inner type-position))))))))

;;; Keys

(defun tls13-cipher-state (session secret)
  (with-slots (tls13-hash tls13-key-length) session
    (multiple-value-bind (key iv) (tls13-traffic-key-and-iv tls13-hash secret tls13-key-length)
      (make-cipher-state :encryption-algorithm :aes :cipher-type :tls13 :mac-length 0
			 :key key :fixed-iv iv :traffic-secret secret :hash tls13-hash))))

(defun tls13-set-read-secret (session secret)
  (with-slots (read-state sequence-number-read session-read-state) session
    (setf read-state (tls13-cipher-state session secret)
	  sequence-number-read 0
	  session-read-state :encrypted)))

(defun tls13-set-write-secret (session secret)
  (with-slots (write-state sequence-number-write session-write-state) session
    (setf write-state (tls13-cipher-state session secret)
	  sequence-number-write 0
	  session-write-state :encrypted)))

(defun transcript-hash (session)
  (with-slots (tls13-hash handshake-messages) session
    (ironclad:digest-sequence tls13-hash handshake-messages)))

(defun tls13-derive-handshake-keys (session)
  "After ServerHello: derive the handshake traffic secrets"
  (with-slots (tls13-hash pre-master-secret handshake-secret
	       client-handshake-traffic-secret server-handshake-traffic-secret) session
    (multiple-value-setq (handshake-secret client-handshake-traffic-secret
			  server-handshake-traffic-secret)
      (tls13-handshake-secrets tls13-hash pre-master-secret (transcript-hash session)))
    (fill pre-master-secret 0)
    (setf pre-master-secret nil)))

(defun tls13-application-traffic-secrets (session)
  "After the server's Finished: the client and server application traffic
secrets"
  (with-slots (tls13-hash handshake-secret master-secret-13) session
    (multiple-value-bind (master client server)
	(tls13-application-secrets tls13-hash handshake-secret (transcript-hash session))
      (setf master-secret-13 master)
      (values client server))))

(defun tls13-set-cipher-suite (session suite)
  (destructuring-bind (code cipher key-length hash) suite
    (declare (ignore cipher))
    (with-slots (cipher-suite tls13-hash tls13-key-length protocol-version) session
      (setf cipher-suite (make-octet-vector :initial-contents code)
	    tls13-hash hash
	    tls13-key-length key-length
	    protocol-version :tls1.3))))

;;; Handshake messages

(defun handshake-message (type body)
  (add-handshake-header type body))

(defun send-handshake-message (session type body)
  (send session +handshake+ (handshake-message type body)))

(defun send-compatibility-change-cipher-spec (session)
  "Middlebox compatibility mode (RFC 8446 D.4): an unprotected
ChangeCipherSpec, which the peer ignores"
  (send-record session +change-cipher-spec+ (make-octet-vector :initial-contents '(1))))

(defun read-handshake-13 (session &rest types)
  "Read the next handshake message, which must be one of TYPES. It is not
added to the transcript: see TLS13-ADD-TO-TRANSCRIPT."
  (let ((message (reassemble-handshake-message session)))
    (unless (member (aref message 0) types)
      (error 'exception
	     :log (format nil "Unexpected handshake message ~D, expected one of ~S"
			  (aref message 0) types)
	     :alert :unexpected-message))
    message))

(defun tls13-add-to-transcript (session message)
  (with-slots (handshake-messages) session
    (setf handshake-messages (cat-vectors handshake-messages message))))

(defmacro with-message-fields ((&rest fields) message &body body)
  "Bind FIELDS of a handshake message's body, as WITH-SPECIFICATION-MAP;
malformed messages are a decode_error"
  `(with-specification-map ,fields
     (subseq ,message 4)
     (error 'exception :log "Malformed handshake message" :alert :decode-error)
     ,@body))

(defun parse-vector (octets length-octets)
  "Split OCTETS, a sequence of elements each preceded by a LENGTH-OCTETS
length, into a list of elements"
  (loop with position = 0
	while (< position (length octets))
	collect (progn
		  (when (> (+ position length-octets) (length octets))
		    (error 'exception :log "Truncated vector" :alert :decode-error))
		  (let* ((length (octets-to-integer octets :start position
							   :end (+ position length-octets)))
			 (end (+ position length-octets length)))
		    (when (> end (length octets))
		      (error 'exception :log "Truncated vector" :alert :decode-error))
		    (prog1 (subseq octets (+ position length-octets) end)
		      (setf position end))))))

(defun parse-key-shares (data)
  "KeyShareClientHello: an alist of (group-code . key-exchange)"
  (unless (and (>= (length data) 2)
	       (= (octets-to-integer data :start 0 :end 2) (- (length data) 2)))
    (error 'exception :log "Malformed key_share extension" :alert :decode-error))
  (let ((shares (loop with position = 2
		      while (< position (length data))
		      collect (progn
				(when (> (+ position 4) (length data))
				  (error 'exception :log "Malformed key_share extension"
						    :alert :decode-error))
				(let* ((group (octets-to-integer data :start position
								      :end (+ position 2)))
				       (length (octets-to-integer data :start (+ position 2)
								       :end (+ position 4)))
				       (end (+ position 4 length)))
				  (when (or (> end (length data)) (zerop length))
				    (error 'exception :log "Malformed key_share extension"
						      :alert :decode-error))
				  (prog1 (cons group (subseq data (+ position 4) end))
				    (setf position end)))))))
    (unless (= (length shares) (length (remove-duplicates shares :key #'car)))
      (error 'exception :log "Duplicate group in key_share" :alert :illegal-parameter))
    shares))

;;; Signatures (RFC 8446 4.4.3)

(defun tls13-signed-content (role transcript-hash)
  "The content covered by a CertificateVerify signature from ROLE"
  (cat-vectors (make-octet-vector :initial-contents (make-list 64 :initial-element 32))
	       (ironclad:ascii-string-to-byte-array
		(if (eql role :server)
		    "TLS 1.3, server CertificateVerify"
		    "TLS 1.3, client CertificateVerify"))
	       (make-octet-vector :initial-contents '(0))
	       transcript-hash))

(defun tls13-scheme-key-type (scheme)
  "The key a TLS 1.3 SignatureScheme needs: :rsa, an ECDSA curve, or NIL if
the scheme is not allowed for TLS 1.3 handshake signatures"
  (destructuring-bind (hash signature) scheme
    (case signature
      (:rsa-pss :rsa)
      (:ecdsa (case hash (:sha256 :secp256r1) (:sha384 :secp384r1))))))

(defun private-key-type (key)
  (if (typep key 'ironclad:rsa-private-key) :rsa (ecdsa-key-curve key)))

(defun public-key-type (key)
  (if (typep key 'ironclad:rsa-public-key) :rsa (ecdsa-key-curve key)))

(defun tls13-choose-signature-scheme (private-key peer-schemes)
  (let ((key-type (private-key-type private-key)))
    (when (eql peer-schemes :default)
      (error 'exception :log "Peer sent no signature_algorithms" :alert :missing-extension))
    (or (find-if (lambda (scheme)
		   (and (member scheme *signature-algorithms* :test #'equal)
			key-type
			(eql (tls13-scheme-key-type scheme) key-type)))
		 peer-schemes)
	(error 'exception
	       :log "No signature scheme in common with the peer for our key"
	       :alert :handshake-failure))))

(defun send-tls13-certificate-verify (session)
  (with-slots (role priv-key peer-signature-algorithms) session
    (let* ((scheme (tls13-choose-signature-scheme priv-key peer-signature-algorithms))
	   (content (tls13-signed-content role (transcript-hash session)))
	   (signature (ecase (second scheme)
			(:rsa-pss (rsassa-pss-sign priv-key content (first scheme)))
			(:ecdsa (ecdsa-sign priv-key (ironclad:digest-sequence
						      (first scheme) content))))))
      (send-handshake-message
       session +certificate-verify+
       (cat-vectors (make-octet-vector :initial-contents (signature-algorithm-octets scheme))
		    (vector-16 signature))))))

(defun receive-tls13-certificate-verify (session message)
  "Verify the peer's CertificateVerify against the transcript so far"
  (with-slots (role pub-key) session
    (with-message-fields ((algorithm 2) (signature (0 65535))) message
      (let* ((scheme (decode-signature-algorithm (aref algorithm 0) (aref algorithm 1)))
	     (content (tls13-signed-content (if (eql role :client) :server :client)
					    (transcript-hash session))))
	(unless (and scheme
		     (member scheme *signature-algorithms* :test #'equal)
		     (tls13-scheme-key-type scheme))
	  (error 'exception
		 :log "CertificateVerify uses a signature scheme we did not offer"
		 :alert :illegal-parameter))
	(unless (and (eql (tls13-scheme-key-type scheme) (public-key-type pub-key))
		     (ecase (second scheme)
		       (:rsa-pss (rsassa-pss-verify pub-key content signature (first scheme)))
		       (:ecdsa (ecdsa-verify pub-key (ironclad:digest-sequence
						      (first scheme) content)
					     signature))))
	  (error 'exception
		 :log "Invalid CertificateVerify signature"
		 :alert :decrypt-error))))))

;;; Certificates

(defun tls13-certificate-message (context certificates)
  "Certificate: a request context and CertificateEntries without extensions"
  (handshake-message
   +certificate+
   (cat-vectors (vector-8 context)
		(vector-24 (apply #'cat-vectors
				  (make-octet-vector :length 0)
				  (loop for certificate in certificates
					collect (vector-24 certificate)
					collect (vector-16 (make-octet-vector :length 0))))))))

(defun receive-tls13-certificate (session message expected-context)
  "Validate the peer's certificates and keep its public key, as for TLS 1.2.
Returns NIL if the list is empty (a client without a certificate)."
  (with-message-fields ((context (0 255)) (certificate-list (0 16777215))) message
    (unless (equalp (or context #()) expected-context)
      (error 'exception :log "Unexpected certificate_request_context"
			:alert :illegal-parameter))
    (let ((certificates
	    ;; CertificateEntry: cert_data<1..2^24-1>, extensions<0..2^16-1>
	    (loop with entries = (or certificate-list #())
		  with position = 0
		  while (< position (length entries))
		  collect (progn
			    (when (> (+ position 3) (length entries))
			      (error 'exception :log "Malformed Certificate" :alert :decode-error))
			    (let* ((length (octets-to-integer entries :start position
								      :end (+ position 3)))
				   (end (+ position 3 length)))
			      (when (or (zerop length) (> (+ end 2) (length entries)))
				(error 'exception :log "Malformed Certificate" :alert :decode-error))
			      (let ((extensions-end (+ end 2 (octets-to-integer entries :start end
											:end (+ end 2)))))
				(when (> extensions-end (length entries))
				  (error 'exception :log "Malformed Certificate"
						    :alert :decode-error))
				(prog1 (subseq entries (+ position 3) end)
				  (setf position extensions-end))))))))
      (when certificates
	;; The TLS 1.2 Certificate message has the same certificate list,
	;; without contexts or extensions
	(handle-handshake (handshake-message
			   +certificate+
			   (vector-24 (apply #'cat-vectors
					     (mapcar #'vector-24 certificates))))
			  session :certificate)
	t))))

;;; Finished

(defun send-tls13-finished (session base-key)
  (with-slots (tls13-hash) session
    (send-handshake-message session +finished+
			    (tls13-finished-verify-data tls13-hash base-key
							(transcript-hash session)))))

(defun receive-tls13-finished (session message base-key)
  (with-slots (tls13-hash) session
    (unless (timing-independent-compare
	     (subseq message 4)
	     (tls13-finished-verify-data tls13-hash base-key (transcript-hash session)))
      (error 'exception :log "Invalid Finished" :alert :decrypt-error))))

;;; Client

(defun handle-tls13-server-hello (session random session-id cipher-suite compression extensions)
  "A ServerHello or HelloRetryRequest selecting TLS 1.3"
  (with-slots (legacy-session-id hello-retry-request key-shares named-curve cookie
	       server-random pre-master-secret protocol-version) session
    (flet ((illegal (why) (error 'exception :log why :alert :illegal-parameter)))
      (unless (equalp (or session-id #()) legacy-session-id)
	(illegal "ServerHello does not echo our legacy_session_id"))
      (let ((suite (tls13-cipher-suite cipher-suite)))
	(unless suite (illegal "Server selected a cipher suite we did not offer"))
	(when (and (eql hello-retry-request t)
		   (not (equalp cipher-suite (slot-value session 'cipher-suite))))
	  (illegal "ServerHello cipher suite differs from the HelloRetryRequest's"))
	(unless (equalp compression #(0)) (illegal "Compression in a TLS 1.3 ServerHello"))
	(tls13-set-cipher-suite session suite))
      (let* ((extensions (parse-hello-extensions extensions))
	     (key-share (cdr (assoc +extension-key-share+ extensions))))
	(dolist (extension extensions)
	  (unless (member (car extension) (list +extension-supported-versions+
						+extension-key-share+ +extension-cookie+))
	    (error 'exception :log "Unexpected extension in ServerHello"
			      :alert :unsupported-extension)))
	(cond
	  ((equalp random +hello-retry-request-random+)
	   (when hello-retry-request
	     (error 'exception :log "Second HelloRetryRequest" :alert :unexpected-message))
	   (unless (and key-share (= (length key-share) 2))
	     (illegal "HelloRetryRequest without a valid selected_group"))
	   (let ((curve (decode-named-curve (octets-to-integer key-share))))
	     (unless (and curve (member curve *named-curves*))
	       (illegal "HelloRetryRequest selected a group we did not offer"))
	     (when (assoc curve key-shares)
	       (illegal "HelloRetryRequest selected a group we already sent a share for"))
	     (let ((cookie-extension (cdr (assoc +extension-cookie+ extensions))))
	       (when cookie-extension
		 (setf cookie (first (parse-vector cookie-extension 2)))))
	     (setf named-curve curve
		   hello-retry-request :received)))
	  (t
	   (when (assoc +extension-cookie+ extensions)
	     (illegal "Cookie in a ServerHello"))
	   (unless key-share
	     (error 'exception :log "ServerHello without key_share" :alert :missing-extension))
	   (unless (>= (length key-share) 4)
	     (error 'exception :log "Malformed key_share" :alert :decode-error))
	   (let* ((curve (decode-named-curve (octets-to-integer key-share :start 0 :end 2)))
		  (private-key (cdr (assoc curve key-shares)))
		  (public-value (first (parse-vector (subseq key-share 2) 2))))
	     (unless private-key
	       (illegal "ServerHello key share is for a group we did not send"))
	     (setf named-curve curve
		   server-random (subseq random 0)
		   pre-master-secret (ecdh-shared-secret curve private-key public-value)))))))))

(defun tls13-client-handshake (session)
  "The rest of a TLS 1.3 handshake, after the first ServerHello"
  (with-slots (hello-retry-request handshake-stage handshake-messages client-hello-octets
	       tls13-hash certificate priv-key state certificate-request-context
	       peer-signature-algorithms client-handshake-traffic-secret
	       server-handshake-traffic-secret) session
    ;; HelloRetryRequest: replace the first ClientHello with its hash in the
    ;; transcript, and send another with a share for the requested group
    (when (eql hello-retry-request :received)
      (setf hello-retry-request t
	    handshake-messages (cat-vectors
				(message-hash-message tls13-hash client-hello-octets)
				(subseq handshake-messages (length client-hello-octets))))
      (send-compatibility-change-cipher-spec session)
      (send-handshake session :client-hello)
      (setf handshake-stage +server-hello+)
      (get-handshake-message session)
      (unless (eql hello-retry-request t)
	(error 'exception :log "Expected a ServerHello" :alert :unexpected-message)))
    (tls13-derive-handshake-keys session)
    (tls13-set-read-secret session server-handshake-traffic-secret)
    ;; EncryptedExtensions
    (let ((message (read-handshake-13 session +encrypted-extensions+)))
      (with-message-fields ((extensions (0 65535))) message
	(dolist (extension (parse-hello-extensions extensions))
	  (when (member (car extension) (list +extension-supported-versions+
					      +extension-key-share+ +extension-cookie+
					      +extension-signature-algorithms+
					      +extension-pre-shared-key+))
	    (error 'exception :log "Forbidden extension in EncryptedExtensions"
			      :alert :illegal-parameter))))
      (tls13-add-to-transcript session message))
    ;; CertificateRequest, then the server's Certificate
    (let ((certificate-requested nil)
	  (message (read-handshake-13 session +certificate-request+ +certificate+)))
      (when (= (aref message 0) +certificate-request+)
	(with-message-fields ((context (0 255)) (extensions (2 65535))) message
	  (let ((algorithms (cdr (assoc +extension-signature-algorithms+
					(parse-hello-extensions extensions)))))
	    (unless algorithms
	      (error 'exception :log "CertificateRequest without signature_algorithms"
				:alert :missing-extension))
	    (setf certificate-request-context (or context (no-octets))
		  peer-signature-algorithms (parse-signature-algorithms-extension algorithms)
		  certificate-requested t)))
	(tls13-add-to-transcript session message)
	(setf message (read-handshake-13 session +certificate+)))
      (unless (receive-tls13-certificate session message #())
	(error 'exception :log "Server sent no certificate" :alert :decode-error))
      (tls13-add-to-transcript session message)
      ;; CertificateVerify, Finished
      (let ((message (read-handshake-13 session +certificate-verify+)))
	(receive-tls13-certificate-verify session message)
	(tls13-add-to-transcript session message))
      (let ((message (read-handshake-13 session +finished+)))
	(receive-tls13-finished session message server-handshake-traffic-secret)
	(tls13-add-to-transcript session message))
      (multiple-value-bind (client-application-secret server-application-secret)
	  (tls13-application-traffic-secrets session)
	(tls13-set-read-secret session server-application-secret)
	;; Our second flight
	(unless (eql hello-retry-request t)
	  (send-compatibility-change-cipher-spec session))
	(tls13-set-write-secret session client-handshake-traffic-secret)
	(when certificate-requested
	  (send session +handshake+
		(tls13-certificate-message certificate-request-context
					   (and priv-key certificate)))
	  (when (and priv-key certificate)
	    (send-tls13-certificate-verify session)))
	(send-tls13-finished session client-handshake-traffic-secret)
	(tls13-set-write-secret session client-application-secret)))
    (setf state :open
	  handshake-messages (make-octet-vector :length 0))
    (format *debug-stream* "~&TLS 1.3 session successfully started~%")))

;;; Server

(defun handle-tls13-client-hello (session buffer random session-id cipher-suites
				  compression-methods extensions)
  "A ClientHello offering TLS 1.3: choose the cipher suite and group, and
compute the shared secret, or decide on a HelloRetryRequest"
  (declare (ignore buffer))
  (with-slots (client-random legacy-session-id hello-retry-request named-curve
	       pre-master-secret ecdhe-private-key ecdh-peer-public-value
	       peer-signature-algorithms cipher-suite) session
    (flet ((illegal (why) (error 'exception :log why :alert :illegal-parameter))
	   (missing (what) (error 'exception :log (format nil "ClientHello without ~A" what)
					     :alert :missing-extension)))
      (unless (equalp compression-methods #(0))
	(illegal "TLS 1.3 ClientHello with compression"))
      (unless (evenp (length cipher-suites))
	(error 'exception :log "Malformed ClientHello" :alert :decode-error))
      (let* ((offered (loop for i from 0 below (length cipher-suites) by 2
			    collect (subseq cipher-suites i (+ i 2))))
	     (suite (some #'tls13-cipher-suite offered)))
	(unless suite
	  (error 'exception :log "No TLS 1.3 cipher suite in common"
			    :alert :handshake-failure))
	(when (and (eql hello-retry-request t)
		   (not (equalp (coerce (first suite) 'vector) cipher-suite)))
	  (illegal "Second ClientHello changed the cipher suites"))
	(tls13-set-cipher-suite session suite))
      (setf client-random (subseq random 0)
	    legacy-session-id (or session-id (no-octets)))
      (let* ((extensions (parse-hello-extensions extensions))
	     (signature-algorithms (cdr (assoc +extension-signature-algorithms+ extensions)))
	     (groups (cdr (assoc +extension-supported-groups+ extensions)))
	     (key-share (cdr (assoc +extension-key-share+ extensions))))
	(unless signature-algorithms (missing "signature_algorithms"))
	(unless groups (missing "supported_groups"))
	(unless key-share (missing "key_share"))
	(setf peer-signature-algorithms
	      (parse-signature-algorithms-extension signature-algorithms))
	(let* ((groups (parse-supported-groups-extension groups))
	       (shares (parse-key-shares key-share))
	       ;; Our preferred group the client sent a share for
	       (curve (find-if (lambda (curve)
				 (assoc (named-curve-code curve) shares))
			       *named-curves*)))
	  (cond
	    (curve
	     (when (and (eql hello-retry-request t) (not (eql curve named-curve)))
	       (illegal "Second ClientHello has no share for the requested group"))
	     (multiple-value-bind (private-key public-value) (ecdh-generate-key-pair curve)
	       (setf named-curve curve
		     ecdhe-private-key private-key
		     ecdh-peer-public-value public-value
		     pre-master-secret (ecdh-shared-secret
					curve private-key
					(cdr (assoc (named-curve-code curve) shares))))))
	    ((eql hello-retry-request t)
	     (illegal "Second ClientHello has no usable key share"))
	    (t
	     ;; No usable share: ask for one, in our preferred group the
	     ;; client supports
	     (let ((curve (find-if (lambda (curve) (member curve groups)) *named-curves*)))
	       (unless curve
		 (error 'exception :log "No group in common" :alert :handshake-failure))
	       (setf named-curve curve
		     hello-retry-request :send)))))))))

(defun tls13-server-hello-message (session random extensions)
  (with-slots (legacy-session-id cipher-suite) session
    (handshake-message
     +server-hello+
     (cat-vectors (make-octet-vector :initial-contents '(3 3))
		  random
		  (vector-8 legacy-session-id)
		  cipher-suite
		  (make-octet-vector :initial-contents '(0))
		  (vector-16 extensions)))))

(defun tls13-server-handshake (session)
  "The rest of a TLS 1.3 handshake, after the ClientHello"
  (with-slots (hello-retry-request handshake-stage handshake-messages tls13-hash
	       named-curve ecdh-peer-public-value certificate priv-key state
	       authenticate-client-p require-authentication-p legacy-session-id
	       peer-signature-algorithms client-handshake-traffic-secret
	       server-handshake-traffic-secret) session
    (let ((compatibility-ccs-sent nil)
	  (supported-version (extension +extension-supported-versions+
					(make-octet-vector :initial-contents '(3 4)))))
      (flet ((send-compatibility-ccs ()
	       ;; Once, after our first handshake message, if the client
	       ;; is in compatibility mode
	       (when (and (plusp (length legacy-session-id))
			  (not compatibility-ccs-sent))
		 (send-compatibility-change-cipher-spec session)
		 (setf compatibility-ccs-sent t))))
	;; HelloRetryRequest
	(when (eql hello-retry-request :send)
	  (setf hello-retry-request t
		handshake-messages (message-hash-message tls13-hash handshake-messages))
	  (send session +handshake+
		(tls13-server-hello-message
		 session +hello-retry-request-random+
		 (cat-vectors supported-version
			      (extension +extension-key-share+
					 (integer-to-octets (named-curve-code named-curve) 2)))))
	  (send-compatibility-ccs)
	  (setf handshake-stage +client-hello+)
	  (get-handshake-message session))
	;; ServerHello
	(send session +handshake+
	      (tls13-server-hello-message
	       session (get-random-octets 32)
	       (cat-vectors supported-version
			    (extension +extension-key-share+
				       (cat-vectors
					(integer-to-octets (named-curve-code named-curve) 2)
					(vector-16 ecdh-peer-public-value))))))
	(send-compatibility-ccs)
	(tls13-derive-handshake-keys session)
	(tls13-set-write-secret session server-handshake-traffic-secret)
	(tls13-set-read-secret session client-handshake-traffic-secret)
	;; EncryptedExtensions, CertificateRequest, Certificate,
	;; CertificateVerify, Finished
	(send-handshake-message session +encrypted-extensions+ (vector-16 (no-octets)))
	(when authenticate-client-p
	  (send-handshake-message
	   session +certificate-request+
	   (cat-vectors (vector-8 (no-octets))
			(vector-16 (create-signature-algorithms)))))
	(send session +handshake+ (tls13-certificate-message (no-octets) certificate))
	(send-tls13-certificate-verify session)
	(send-tls13-finished session server-handshake-traffic-secret)
	(multiple-value-bind (client-application-secret server-application-secret)
	    (tls13-application-traffic-secrets session)
	  (tls13-set-write-secret session server-application-secret)
	  ;; The client's second flight
	  (when authenticate-client-p
	    (let ((message (read-handshake-13 session +certificate+)))
	      (cond ((receive-tls13-certificate session message #())
		     (tls13-add-to-transcript session message)
		     (let ((message (read-handshake-13 session +certificate-verify+)))
		       (receive-tls13-certificate-verify session message)
		       (tls13-add-to-transcript session message)))
		    (require-authentication-p
		     (error 'exception :log "Client sent no certificate"
				       :alert :certificate-required))
		    (t
		     (tls13-add-to-transcript session message)))))
	  (let ((message (read-handshake-13 session +finished+)))
	    (receive-tls13-finished session message client-handshake-traffic-secret)
	    (tls13-add-to-transcript session message))
	  (tls13-set-read-secret session client-application-secret)))
      (setf state :open
	    handshake-messages (make-octet-vector :length 0))
      (format *debug-stream* "~&TLS 1.3 session successfully started~%"))))

;;; After the handshake (RFC 8446 4.6)

(defun send-tls13-key-update (session update-requested)
  "Send a KeyUpdate, then switch to the next write keys"
  (with-slots (write-state) session
    (send-handshake-message session +key-update+
			    (make-octet-vector :initial-contents
					       (list (if update-requested 1 0))))
    (tls13-set-write-secret session (tls13-next-traffic-secret
				     (cs-hash write-state)
				     (cs-traffic-secret write-state)))))

(defun tls13-post-handshake (session content)
  "Handle the handshake messages in CONTENT, a handshake record received
after the handshake: NewSessionTicket (ignored, there is no resumption) and
KeyUpdate"
  (with-slots (role read-state handshake-buffer handshake-messages) session
    (loop for message = (reassemble-handshake-message session content)
	  do (setf content nil)
	     (switch ((aref message 0) :test #'=)
	       (+new-session-ticket+
		(unless (eql role :client)
		  (error 'exception :log "NewSessionTicket from a client"
				    :alert :unexpected-message)))
	       (+key-update+
		(unless (= (length message) 5)
		  (error 'exception :log "Malformed KeyUpdate" :alert :decode-error))
		(let ((request (aref message 4)))
		  (unless (<= request 1)
		    (error 'exception :log "Invalid KeyUpdate" :alert :illegal-parameter))
		  (tls13-set-read-secret session (tls13-next-traffic-secret
						  (cs-hash read-state)
						  (cs-traffic-secret read-state)))
		  (when (= request 1)
		    (send-tls13-key-update session nil))))
	       (otherwise
		(error 'exception :log "Unexpected handshake message after the handshake"
				  :alert :unexpected-message)))
	  while (plusp (length handshake-buffer)))
    ;; Post-handshake messages are not part of any transcript
    (setf handshake-messages (make-octet-vector :length 0))))
