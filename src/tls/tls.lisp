(in-package :cl-tls)

(defparameter *version* 1)
(defparameter *log-level* 1)

(defconstant +change-cipher-spec+ 20)
(defconstant +alert+ 21)
(defconstant +handshake+ 22)
(defconstant +application-data+ 23)

(defconstant +hello-request+ 0)
(defconstant +client-hello+ 1)
(defconstant +server-hello+ 2)
(defconstant +certificate+ 11)
(defconstant +server-key-exchange+ 12)
(defconstant +certificate-request+ 13)
(defconstant +server-hello-done+ 14)
(defconstant +certificate-verify+ 15)
(defconstant +client-key-exchange+ 16)
(defconstant +finished+ 20)

(defparameter *max-fragment-length* (+ (expt 2 14) 2048))

(defparameter *max-certificate-chain-length* 20)

(defparameter *max-handshake-message-length* (expt 2 18)
  "Longest handshake message accepted, in octets. The format allows 2^24 - 1;
OpenSSL's default limit on a certificate list is 100 KiB.")

(defparameter *tls-versions* '(:tls1.3 :tls1.2)
  "The protocol versions cl-tls offers and accepts, :tls1.3 and/or :tls1.2.
The highest version both peers support is used.")

(defun tls13-enabled-p ()
  (member :tls1.3 *tls-versions*))

(defun tls12-enabled-p ()
  (member :tls1.2 *tls-versions*))

(defparameter *allow-legacy-server-connect* nil
  "When false (the default), a client aborts the handshake with servers that
do not support secure renegotiation (RFC 5746), as OpenSSL does. Such a
server cannot tell a renegotiation spliced in by an attacker from an initial
handshake, so the connection may be subject to plaintext injection.")

(define-condition exception (error)
  ((log :initarg :log :accessor log-info)
   (alert :initarg :alert :accessor alert)))

(define-condition tls-stream-error (stream-error)
  ())

(define-condition tls-error (error)
  ((text :initarg :text :accessor text)))

(defclass hello-extensions ()
  ((host-name :initarg :host-name
	      :initform nil
	      :accessor host-name)
   (max-fragment-length :initarg :max-fragment-length
			:initform nil
			:accessor max-fragment-length)
   (client-certificate-url :initarg :client-certificate-url
			   :initform nil
			   :accessor client-certificate-url)
   (supported-signature-algorithms :initarg :supported-signature-algorithms
				   :initform :default
				   :accessor supported-signature-algorithms)
   ;; Named curves offered by the client, :default if it didn't say
   (supported-groups :initform :default
		     :accessor supported-groups)))

(defclass session ()
  ((role :initarg :role)
   (version :initform (make-octet-vector :initial-contents #(3 3))
	    :initarg :version)
   (hello-version :initform (make-octet-vector :initial-contents #(3 3))
		  :initarg :version)
   (resumable :initform nil
	      :initarg :resumable)
   (ciphers :initarg :ciphers)
   (state :initform :connecting) 	;Connection state of the TLS stream
   (handshake-stage :initform nil)	;Handshake stage
   (certificate-requested :initform nil)
   (remote-certificate-type :initform nil)
   (cipher-suite :initform nil)
   (session-id :initform nil)
   (sequence-number-write :initform 0)
   (sequence-number-read :initform 0)
   (session-read-state :initform :null)
   (session-write-state :initform :null)
   (client-random :initform nil)
   (server-random  :initform nil)
   (master-secret  :initform nil)
   (key-exchange-method  :initform nil)
   (authentication-method  :initform nil)
   (encryption-algorithm  :initform nil)
   (cipher-mode  :initform nil)
   (mac-algorithm  :initform nil)
   (block-size  :initform nil)
   (cipher-type  :initform nil)
   (requested-cert-type :initform nil)
   (supported-sig-algos :initform nil)
   (dh-params :initform nil)
   (dh-Y :initform nil)
   (dhe-private-key :initform nil)
   ;; ECDHE
   (named-curve :initform nil)
   (ecdhe-private-key :initform nil)
   (ecdh-peer-public-value :initform nil)
   (prf-algorithm :initform :sha256)
   (fixed-iv-length :initform 0)	;Implicit AEAD nonce length
   (extensions-data :initform (make-instance 'hello-extensions))
   ;; RFC 5746 secure renegotiation
   (secure-renegotiation :initform nil)
   (client-verify-data :initform nil)	;From the last completed handshake
   (server-verify-data :initform nil)
   ;; Key size
   (mac-key-length :initform 0)
   (enc-key-length :initform 0)
   (record-iv-length :initform 0)
   ;; Keying material
   (key_block :initform nil)
   (client-write-mac-key :initform nil)
   (server-write-mac-key :initform nil)
   (client-write-key :initform nil)
   (server-write-key :initform nil)
   (client-write-iv :initform nil)
   (server-write-iv :initform nil)
   (peer-dns-name :initform nil
		  :initarg :peer-dns-name)
   (peer-ip-addresses :initform nil
		      :initarg :peer-ip-addresses)
   (certificate :initarg :certificate
		:initform nil)
   (ca-certificates :initarg :ca-certificates
		    :initform nil)
   (io-stream :initform nil
	      :initarg :io-stream)
   (input-stream :initform nil
		 :initarg :input-stream)
   (output-stream :initform nil
		  :initarg :output-stream)
   (pub-key :accessor pub-key
	    :initform nil)
   (priv-key :initarg :private-key
	     :initform nil)
   ;; Connection states (RFC 5246 6.1): NIL means no protection
   (read-state :initform nil)
   (write-state :initform nil)
   (pending-read-state :initform nil)
   (pending-write-state :initform nil)
   (pre-master-secret :accessor pre-master-secret
		      :initform nil)
   (handshake-messages :accessor handshake-messages
		       :initform (fast-io:make-octet-vector 0))
   ;; Received handshake octets not yet returned as a complete message
   (handshake-buffer :initform (fast-io:make-octet-vector 0))
   ;; :tls1.2 or :tls1.3, once negotiated
   (protocol-version :initform nil)
   ;; TLS 1.3 (see tls13.lisp)
   (tls13-hash :initform nil)		;Cipher suite hash
   (tls13-key-length :initform nil)
   (key-shares :initform nil)		;Client: alist of (curve . private-key)
   (legacy-session-id :initform nil)	;Sent or echoed
   (hello-retry-request :initform nil)	;An HRR was sent or received
   (cookie :initform nil)		;From a HelloRetryRequest
   (client-hello-octets :initform nil)	;The first ClientHello, for HRR
   (handshake-secret :initform nil)
   (master-secret-13 :initform nil)
   (client-handshake-traffic-secret :initform nil)
   (server-handshake-traffic-secret :initform nil)
   (peer-signature-algorithms :initform :default)
   (certificate-request-context :initform nil)))

(defclass shared-session-slots ()
  ((role :Initform :server
	 :initarg :role
	 :allocation :class)
   (certificate  :initform nil
		 :initarg :certificate
		 :allocation :class)
   (ca-certificates :initform nil
		    :initarg :ca-certificates
		    :allocation :class)
   (resumable :initform nil
	      :initarg :resumable
	      :allocation :class)
   (ciphers :initarg :ciphers
	    :allocation :class)
   (pub-key :initform nil
	    :allocation :class)
   (priv-key :initform nil
	     :initarg :private-key
	     :allocation :class)
   (dh-params :initform nil
	      :initarg :dh-params
	      :allocation :class)
   (version :initform (fast-io:octets-from #(3 3))
	    :initarg :version
	    :allocation :class)
   (authenticate-client-p :initform nil
			  :initarg :authenticate-client-p
			  :allocation :class)
   (require-authentication-p :initform nil
			     :initarg :require-authentication-p
			     :allocation :class)))

(defclass server-session (shared-session-slots session)
  ())

(defclass client-session (session)
  ((role :initform :client)))

(defun renegotiating-p (session)
  "True if a previous handshake has completed on this session"
  (and (slot-value session 'server-verify-data) t))

(defun get-session-id ()
  (get-random-octets 4))

(defgeneric send-record (session content-type payload &key))

(defmethod send-record ((session session) content-type payload
			&key (start 0) (end (length payload)))
  (handler-case
      (with-slots (version sequence-number-write io-stream output-stream) session
	(let* ((stream (or io-stream output-stream))
	       (payload-length (- end start)))
	  (write-byte content-type stream)
	  (write-sequence version stream)
	  (write-sequence (integer-to-octets payload-length 2) stream)
	  (write-sequence payload stream :start start :end end)
	  (finish-output stream))
	(incf sequence-number-write))
    (stream-error ()
      (error 'tls-stream-error))))

(defconstant +max-plaintext-length+ (expt 2 14)
  "Maximum length of a TLSPlaintext fragment")

(defgeneric encrypt (session plaintext))

(defmethod encrypt ((session session) plaintext)
  "Encrypt PLAINTEXT in place under the current write state. For block
ciphers, the first record-iv-length octets are the record's explicit IV,
which is left in the clear."
  (let* ((state (slot-value session 'write-state))
	 (iv-length (cs-record-iv-length state)))
    (ecase (cs-encryption-algorithm state)
      ((:aes :3des)
       (ironclad:encrypt-in-place
	(ironclad:make-cipher (cs-encryption-algorithm state)
			      :key (cs-key state)
			      :mode (cs-cipher-mode state)
			      :initialization-vector (subseq plaintext 0 iv-length))
	plaintext :start iv-length))
      (:rc4
       (ironclad:encrypt-in-place (cs-cipher-object state) plaintext))
      (:null nil))))

(defgeneric decrypt (session ciphertext))

(defmethod decrypt ((session session) ciphertext)
  "Decrypt CIPHERTEXT in place under the current read state"
  (let* ((state (slot-value session 'read-state))
	 (iv-length (cs-record-iv-length state)))
    (ecase (cs-encryption-algorithm state)
      ((:aes :3des)
       (ironclad:decrypt-in-place
	(ironclad:make-cipher (cs-encryption-algorithm state)
			      :key (cs-key state)
			      :mode (cs-cipher-mode state)
			      :initialization-vector (subseq ciphertext 0 iv-length))
	ciphertext :start iv-length))
      (:rc4
       (ironclad:decrypt-in-place (cs-cipher-object state) ciphertext))
      (:null nil))))

(defun record-header-data (sequence-number content-type version length)
  "seq_num + type + version + length, as covered by the MAC (RFC 5246
6.2.3.1) and the AEAD additional data (6.2.3.3)"
  (let ((data (make-array 13 :element-type 'octet)))
    (replace data (integer-to-octets sequence-number 8))
    (setf (aref data 8) content-type)
    (replace data version :start1 9)
    (replace data (integer-to-octets length 2) :start1 11)
    data))

(defun make-gcm (state explicit-nonce)
  "An AES-GCM context for one record: the nonce is the implicit
client/server_write_IV followed by the record's explicit nonce (RFC 5288 3)"
  (ironclad:make-authenticated-encryption-mode
   :gcm
   :cipher-name :aes
   :key (coerce (cs-key state) '(simple-array (unsigned-byte 8) (*)))
   :initialization-vector (coerce (cat-vectors (cs-fixed-iv state) explicit-nonce)
				  '(simple-array (unsigned-byte 8) (*)))))

(defconstant +aead-explicit-nonce-length+ 8)
(defconstant +aead-tag-length+ 16)

(defun record-mac (state sequence-number version content-type message)
  "The MAC of a record (RFC 5246 6.2.3.1)"
  (let ((hmac (ironclad:make-hmac (cs-mac-key state) (cs-mac-algorithm state)))
	(mac-seed (make-array (+ 8 1 2 2 (length message)) :element-type 'octet)))
    ;; seq_num
    (replace mac-seed (integer-to-octets sequence-number 8))
    ;; TLSCompressed.type
    (setf (aref mac-seed 8) content-type)
    ;; TLSCompressed.version
    (replace mac-seed version :start1 9)
    ;; TLSCompressed.length
    (replace mac-seed (integer-to-octets (length message) 2) :start1 11)
    ;; TLSCompressed.fragment
    (replace mac-seed message :start1 13)
    (ironclad:update-hmac hmac mac-seed)
    (ironclad:hmac-digest hmac)))

(defun calculate-mac (session content-type message)
  "MAC of an outgoing record"
  (with-slots (write-state sequence-number-write version) session
    (record-mac write-state sequence-number-write version content-type message)))

(defun calculate-verification-mac (session content-type message)
  "Expected MAC of an incoming record"
  (with-slots (read-state sequence-number-read version) session
    (record-mac read-state sequence-number-read version content-type message)))

(defgeneric ciphertext-to-compressed (session content-type ciphertext))

(defmethod ciphertext-to-compressed ((session session) content-type ciphertext)
  "Decrypt and authenticate a record under the current read state, returning
its content. Any failure is reported as bad_record_mac, with no distinction
between bad padding and a bad MAC (RFC 5246 6.2.3.2)."
  (let* ((state (slot-value session 'read-state))
	 (mac-length (cs-mac-length state)))
    (flet ((bad-record-mac (why)
	     (error 'exception :log why :alert :bad-record-mac)))
      (ecase (cs-cipher-type state)
	(:tls13
	 ;; Returns the content and its real type
	 (tls13-unprotect session content-type ciphertext))
	(:aead
	 ;; GenericAEADCipher: explicit nonce, ciphertext, tag
	 (let ((length (length ciphertext)))
	   (unless (>= length (+ +aead-explicit-nonce-length+ +aead-tag-length+))
	     (bad-record-mac "Invalid GenericAEADCipher length"))
	   (let* ((content-end (- length +aead-tag-length+))
		  (mode (make-gcm state (subseq ciphertext 0 +aead-explicit-nonce-length+)))
		  (content
		    (ironclad:decrypt-message
		     mode
		     (coerce (subseq ciphertext +aead-explicit-nonce-length+ content-end)
			     '(simple-array (unsigned-byte 8) (*)))
		     :associated-data
		     (with-slots (sequence-number-read version) session
		       (record-header-data sequence-number-read content-type version
					   (- content-end +aead-explicit-nonce-length+))))))
	     (unless (timing-independent-compare (ironclad:produce-tag mode)
						 (subseq ciphertext content-end))
	       (bad-record-mac "Invalid tag in GenericAEADCipher"))
	     content)))
	(:block
	 (let* ((iv-length (cs-record-iv-length state))
		(block-size (cs-block-size state))
		(length (- (length ciphertext) iv-length)))
	   ;; GenericBlockCipher: the IV, then whole blocks holding at
	   ;; least the MAC and the padding_length octet
	   (unless (and (plusp length)
			(zerop (mod length block-size))
			(> length mac-length))
	     (bad-record-mac "Invalid GenericBlockCipher length"))
	   (decrypt session ciphertext)
	   (let* ((end (length ciphertext))
		  (padding-length (aref ciphertext (1- end)))
		  (padding-ok
		    (and (<= (+ padding-length 1 mac-length) length)
			 ;; Every padding octet must equal padding_length.
			 ;; Check them all rather than stopping at the first
			 ;; mismatch.
			 (zerop (loop for i from (- end padding-length 1) below end
				      sum (logxor (aref ciphertext i) padding-length)))))
		  ;; With bad padding, carry on as if there were none, so
		  ;; that a MAC is computed either way
		  (content-end (- end mac-length
				  (if padding-ok (1+ padding-length) 1)))
		  (content (subseq ciphertext iv-length content-end))
		  (mac-ok (timing-independent-compare
			   (calculate-verification-mac session content-type content)
			   (subseq ciphertext content-end (+ content-end mac-length)))))
	     (unless (and padding-ok mac-ok)
	       (bad-record-mac "Bad padding or MAC in GenericBlockCipher"))
	     content)))
	(:stream
	 (unless (>= (length ciphertext) mac-length)
	   (bad-record-mac "Invalid GenericStreamCipher length"))
	 (decrypt session ciphertext)
	 (let* ((content-length (- (length ciphertext) mac-length))
		(content (subseq ciphertext 0 content-length)))
	   (unless (timing-independent-compare
		    (calculate-verification-mac session content-type content)
		    (subseq ciphertext content-length))
	     (bad-record-mac "Invalid MAC in GenericStreamCipher"))
	   content))))))

(defun encrypt-and-send (session content-type content
			 &key (start 0) (end (length content)))
  "Protect CONTENT[START, END) under the current write state and send it as
one record"
  (let* ((state (slot-value session 'write-state))
	 (mac-length (cs-mac-length state))
	 (content-length (- end start))
	 (mac (and (plusp mac-length)
		   (calculate-mac session content-type (subseq content start end)))))
    (ecase (cs-cipher-type state)
      (:tls13
       (send-record session +application-data+
		    (tls13-protect session content-type (subseq content start end))))
      (:aead
       ;; The sequence number is a unique explicit nonce (RFC 5288 3)
       (with-slots (sequence-number-write version) session
	 (let* ((explicit-nonce (integer-to-octets sequence-number-write
						   +aead-explicit-nonce-length+))
		(mode (make-gcm state explicit-nonce))
		(ciphertext
		  (ironclad:encrypt-message
		   mode
		   (coerce (subseq content start end)
			   '(simple-array (unsigned-byte 8) (*)))
		   :associated-data (record-header-data sequence-number-write
							content-type version
							content-length))))
	   (send-record session content-type
			(cat-vectors explicit-nonce ciphertext
				     (ironclad:produce-tag mode))))))
      (:block
       (let* ((iv-length (cs-record-iv-length state))
	      (block-size (cs-block-size state))
	      ;; padding_length octets of padding plus the padding_length
	      ;; octet itself complete the last block
	      (padding-length (- block-size 1
				 (mod (+ content-length mac-length) block-size)))
	      (record (make-array (+ iv-length content-length mac-length
				     padding-length 1)
				  :element-type 'octet)))
	 ;; A fresh random IV, written into the record itself
	 (replace record (get-random-octets iv-length))
	 (replace record content :start1 iv-length :start2 start :end2 end)
	 (replace record mac :start1 (+ iv-length content-length))
	 (fill record padding-length
	       :start (+ iv-length content-length mac-length))
	 (encrypt session record)
	 (send-record session content-type record)))
      (:stream
       (let ((record (make-array (+ content-length mac-length)
				 :element-type 'octet)))
	 (replace record content :start2 start :end2 end)
	 (replace record mac :start1 content-length)
	 (encrypt session record)
	 (send-record session content-type record))))))

(defgeneric send (session content-type payload))

(defmethod send ((session session) content-type payload)
  "Fragment -> (optionally) Compress -> Apply MAC -> Encrypt -> Transmit"
  (with-slots (session-write-state handshake-messages) session
    ;; Append to handshake messages for verified_data--except hello requests and finished messages
    (when (and (= content-type +handshake+)
	       (or (eql (slot-value session 'protocol-version) :tls1.3)
		   (and (/= (aref payload 0) +finished+)
			(/= (aref payload 0) +hello-request+))))
      (setf handshake-messages
	    (cat-vectors handshake-messages payload)))
    ;; Fragment and send
    (loop
      with data-length = (length payload)
      for index from 0 by +max-plaintext-length+
      while (< index data-length)
      for end = (min (+ index +max-plaintext-length+) data-length)
      do (if (eql :encrypted session-write-state)
	     (encrypt-and-send session content-type payload :start index :end end)
	     (send-record session content-type payload :start index :end end)))))

(defgeneric send-handshake (session handshake-type))

(defun add-handshake-header (handshake-type buffer)
  (fast-io:with-fast-output (out)
    (fast-io:fast-write-byte handshake-type out)
    (fast-io:fast-write-sequence (integer-to-octets (length buffer) 3) out)
    (fast-io:fast-write-sequence buffer out)))

(defmethod send-handshake ((session session) (handshake-type (eql :server-hello)))
  (let ((msg
	  (fast-io:with-fast-output (msg)
	    (with-slots (resumable version cipher-suite server-random
			 secure-renegotiation client-verify-data
			 server-verify-data) session
	      (setf server-random (make-array 32 :element-type 'octet))
	      (setf (subseq server-random 0 4) (integer-to-octets (gmt-unix-time) 4))
	      (setf (subseq server-random 4) (get-random-octets 28))
	      ;; Negotiating TLS 1.2 while supporting 1.3 (RFC 8446 4.1.3)
	      (when (tls13-enabled-p)
		(replace server-random +tls12-downgrade-sentinel+ :start1 24))
	      (fast-io:fast-write-sequence version msg)
	      (fast-io:fast-write-sequence server-random msg)
	      ;; TODO: No session-id for now
	      (fast-io:fast-write-byte 0 msg)
	      ;; Cipher suite
	      (fast-io:fast-write-sequence cipher-suite msg)
	      ;; No compression
	      (fast-io:fast-write-byte 0 msg)
	      ;; Extensions
	      (when secure-renegotiation
		(let ((extensions
			(create-renegotiation-info
			 (if (renegotiating-p session)
			     (cat-vectors client-verify-data server-verify-data)
			     (make-octet-vector :length 0)))))
		  (fast-io:fast-write-sequence
		   (integer-to-octets (length extensions) 2) msg)
		  (fast-io:fast-write-sequence extensions msg)))))))
    (send
     session
     +handshake+
     (add-handshake-header +server-hello+ msg))))

(defmethod send-handshake ((session session) (handshake-type (eql :certificate)))
  (with-slots (certificate) session
    (send
     session
     +handshake+
     (fast-io:with-fast-output (msg)
       ;; Handshake type
       (fast-io:fast-write-byte +certificate+ msg)
       ;; Handshake length
       (fast-io:fast-write-sequence
	(Integer-to-octets (+ 3
			      (* 3 (length certificate))
			      (loop for cert in certificate summing (length cert))) 3)
	msg)
       ;; Certificates length
       (fast-io:fast-write-sequence
	(Integer-to-octets (+ (* 3 (length certificate))
			      (loop for cert in certificate summing (length cert))) 3)
	msg)
       (loop for cert in certificate do
	 ;; Certificate length
	 (fast-io:fast-write-sequence (integer-to-octets (length cert) 3) msg)
	 ;; Certificate
	 (fast-io:fast-write-sequence cert msg))))))

(defmethod send-handshake ((session session) (handshake-type (eql :client-certificate)))
  (send-handshake session :certificate))

(defmethod send-handshake ((session session) (handshake-type (eql :certificate-verify)))
  (send
   session
   +handshake+
   (add-handshake-header
    +certificate-verify+
    (with-slots (handshake-messages) session
      (digitally-sign session handshake-messages)))))

(defparameter *certificate-request-msg*
  (let* ((client-certificate-types
	   ;; rsa_sign dss_sign rsa_fixed_dh dss_fixed_dh ecdsa_sign
	   (make-octet-vector :initial-contents #(#x01 #x02 #x03 #x04 #x40)))
	 (supported-algs (encode-signature-algorithms *signature-algorithms*)))
    (fast-io:with-fast-output (msg)
      ;; Handshake type
      (fast-io:fast-write-byte +certificate-request+ msg)
      ;; Length
      (fast-io:fast-write-sequence
       (integer-to-octets (+ 1 (length client-certificate-types)
			     2 (length supported-algs)
			     2)
			  3)
       msg)
      (fast-io:fast-write-byte (length client-certificate-types) msg)
      (fast-io:fast-write-sequence client-certificate-types msg)
      (fast-io:writeu16-be (length supported-algs) msg)
      (fast-io:fast-write-sequence supported-algs msg)
      (fast-io:writeu16-be 0 msg))))

(defmethod send-handshake ((session session) (handshake-type (eql :certificate-request)))
  (send
   session
   +handshake+
   *certificate-request-msg*))

(defmethod send-handshake ((session session) (handshake-type (eql :server-key-exchange)))
  (with-slots (authentication-method
	       key-exchange-method pre-master-secret
	       client-random server-random dhe-private-key
	       priv-key dh-params named-curve ecdhe-private-key) session
    (let* ((server-dh-params
	     (if (eql key-exchange-method :ecdhe)
		 ;; ServerECDHParams: named_curve, then the public point
		 (multiple-value-bind (private-key public-value)
		     (ecdh-generate-key-pair named-curve)
		   (setf ecdhe-private-key private-key)
		   (fast-io:with-fast-output (out)
		     (fast-io:fast-write-byte 3 out) ;ECCurveType named_curve
		     (fast-io:writeu16-be (named-curve-code named-curve) out)
		     (fast-io:fast-write-byte (length public-value) out)
		     (fast-io:fast-write-sequence public-value out)))
	     (fast-io:with-fast-output (out)
	       (with-slots (p g) dh-params
		 (multiple-value-bind (x y)
		     (make-dh-key-pair dh-params
				       (when (eql key-exchange-method :dh)
					 priv-key))
		   ;; Save the private DH value
		   (or (and (eql key-exchange-method :dh)
			    priv-key)
		       (setf dhe-private-key x))
		   (let ((dh_p (integer-to-octets p))
			 (dh_g (integer-to-octets g))
			 (dh_Ys (integer-to-octets y)))
		     (fast-io:writeu16-be (length dh_p) out)
		     (fast-io:fast-write-sequence dh_p out)
		     (fast-io:writeu16-be (length dh_g) out)
		     (fast-io:fast-write-sequence dh_g out)
		     (fast-io:writeu16-be (length dh_Ys) out)
		     (fast-io:fast-write-sequence dh_Ys out)))))))
	   (msg
	     (fast-io:with-fast-output (out)
	       (cond
		 ((and (eql key-exchange-method :anon)
		       (eql authentication-method :dh))
		  (fast-io:fast-write-sequence server-dh-params out))
		 ((and (member key-exchange-method '(:dhe :ecdhe))
		       (member authentication-method '(:rsa :dsa :ecdsa)))
		  (fast-io:fast-write-sequence server-dh-params out)
		  (fast-io:fast-write-sequence
		   (sign-dh-params session server-dh-params) out))))))
      (send
       session
       +handshake+
       (add-handshake-header +server-key-exchange+ msg)))))

(defmethod send-handshake ((session session) (handshake-type (eql :server-hello-done)))
  (send
   session
   +handshake+
   (let ((msg (make-array 4 :element-type 'octet :initial-element 0)))
     (setf (aref msg 0) +server-hello-done+)
     msg)))

(defmethod send-handshake ((session session) (handshake-type (eql :finished)))
  (with-slots (role master-secret handshake-messages prf-algorithm
	       client-verify-data server-verify-data) session
    (let* ((label (if (eql role :client) "client finished" "server finished"))
	   (msg (make-array 16 :element-type 'octet))
	   (verify-data (prf master-secret label
			     (ironclad:digest-sequence prf-algorithm handshake-messages)
			     12 prf-algorithm)))
      ;; Handshake type
      (setf (aref msg 0) +finished+)
      ;; Handshake length
      (replace msg (integer-to-octets 12 3) :start1 1)
      ;; Handshake contents
      (replace msg verify-data :start1 4)
      ;; Kept for renegotiation_info (RFC 5746)
      (if (eql role :client)
	  (setf client-verify-data verify-data)
	  (setf server-verify-data verify-data))
      ;; The server's finished will include this message
      (when (eql role :client)
        (setf handshake-messages
	      (cat-vectors handshake-messages msg)))
      (send session +handshake+ msg))))

(defmethod send-handshake ((session session) (handshake-type (eql :client-key-exchange)))
  (send
   session
   +handshake+
   (add-handshake-header
    +client-key-exchange+
    (with-slots
	  (key-exchange-method
	   pre-master-secret
	   hello-version pub-key dh-params dh-Y
	   named-curve ecdh-peer-public-value) session
      (cond
	((eql key-exchange-method :ecdhe)
	 (multiple-value-bind (private-key public-value)
	     (ecdh-generate-key-pair named-curve)
	   (setf pre-master-secret
		 (ecdh-shared-secret named-curve private-key ecdh-peer-public-value))
	   ;; ClientECDiffieHellmanPublic
	   (fast-io:with-fast-output (out)
	     (fast-io:fast-write-byte (length public-value) out)
	     (fast-io:fast-write-sequence public-value out))))
	((eql key-exchange-method :rsa)
	 (fast-io:with-fast-output (out)
	   (setf pre-master-secret (make-array 48 :element-type 'octet))
	   (replace pre-master-secret hello-version)
	   (setf (subseq pre-master-secret 2) (get-random-octets 46))
	   (let ((encrypted-premaster (rsa-encrypt pre-master-secret pub-key)))
	     (fast-io:writeu16-be (length encrypted-premaster) out)
	     (fast-io:fast-write-sequence encrypted-premaster out))))
	((eql key-exchange-method :dh)
	 (fast-io:make-octet-vector 0))
	((eql key-exchange-method :dhe)
	 (let* ((Y (multiple-value-bind (secret-exp public-value)
		       (make-dh-key-pair dh-params)
		     ;; Generate the DH secret, which is the PreMasterSecret
		     (setf pre-master-secret
			   (integer-to-octets
			    (compute-shared-secret dh-params secret-exp dh-Y)))
		     ;; Strip leading bytes that are zero from the pre-master value
		     (when (zerop (aref pre-master-secret 0))
		       (setf pre-master-secret
			     (subseq pre-master-secret
				     (position-if #'plusp pre-master-secret))))
		     (integer-to-octets public-value))))
	   (fast-io:with-fast-output (out)
	     ;; DH public value length
	     (fast-io:writeu16-be (length Y) out)
	     ;; Content - the dh public value
	     (fast-io:fast-write-sequence Y out)))))))))

(defgeneric handle-handshake (message session type))

(defmethod handle-handshake (buffer session (type (eql :client-key-exchange)))
  (with-slots
	(key-exchange-method
	 pre-master-secret priv-key dhe-private-key
	 hello-version dh-params dh-Y named-curve ecdhe-private-key) session
    (cond
      ((eql key-exchange-method :ecdhe)
       ;; ClientECDiffieHellmanPublic: ecdh_Yc<1..255>
       (let ((body (subseq buffer 4)))
	 (unless (and (>= (length body) 2)
		      (= (aref body 0) (1- (length body))))
	   (error 'exception
		  :log "Malformed ClientKeyExchange message"
		  :alert :decode-error))
	 (setf pre-master-secret
	       (ecdh-shared-secret named-curve ecdhe-private-key (subseq body 1)))))
      ((eql key-exchange-method :rsa)
       (let ((R (get-random-octets 46))
	     (M (rsa-decrypt (subseq buffer 6) priv-key)))
	 (cond ((and M
		     (= 48 (length M)))
		(setf pre-master-secret
		      (cat-vectors hello-version (subseq M 2))))
	       (t
		(setf pre-master-secret
		      (cat-vectors hello-version R))))))
      ((or (eql key-exchange-method :dh)
           (eql key-exchange-method :dhe))
       (setf buffer (subseq buffer 4))
       (cond
	 ((= (length buffer) 2)
	  (or dh-Y
	      (error 'exception
		     :log "Invalid clientKeyExchange message"
		     :alert :handshake-failure))
	  )
	 ((> (length buffer) 2)
	  ;; ClientDiffieHellmanPublic: dh_Yc<1..2^16-1>
	  (unless (= (octets-to-integer buffer :start 0 :end 2) (- (length buffer) 2))
	    (error 'exception
		   :log "Malformed ClientKeyExchange message"
		   :alert :decode-error))
	  (let ((y (octets-to-integer buffer :start 2)))
	    (check-dh-public-value dh-params y)
	    (setf pre-master-secret
		  (integer-to-octets
		   (compute-shared-secret
		    dh-params (or (and (eql key-exchange-method :dh)
				       priv-key)
				  dhe-private-key)
		    y)))))
	 (t
	  (error 'exception
		 :log "Malformed ClientKeyExchange message"
		 :alert :decode-error)))))))

(defmethod handle-handshake (buffer session (type (eql :certificate-verify)))
  (with-slots (handshake-messages) session
    (with-specification-map ((algorithm 2)
			     (signature (0 65535)))
      (subseq buffer 4)
      (error 'exception
	     :log "Malformed CertificateVerify"
	     :alert :decode-error)
      (or (verify-signed-data session handshake-messages algorithm signature)
	  (error 'exception
		 :log "Signature verification failed in certificateVerify"
		 :alert :decrypt-error)))))

(defgeneric send-change-cipher-spec (session))

(defmethod send-change-cipher-spec (session)
  (with-slots (sequence-number-write session-write-state
	       write-state pending-write-state) session
    (unless pending-write-state
      (error "No pending write state to change to; call GEN-KEY-MATERIAL first"))
    ;; Sent under the current write state, after which the pending one
    ;; takes effect
    (send session +change-cipher-spec+
	  (fast-io:octets-from #(1)))
    (setf write-state pending-write-state
	  pending-write-state nil
	  sequence-number-write 0
	  session-write-state :encrypted)))

(defmethod send-handshake ((session session) (handshake-type (eql :client-hello)))
  (with-slots (version resumable client-random legacy-session-id client-hello-octets
	       session-id ciphers peer-dns-name client-verify-data) session
    (let ((msg (fast-io:with-fast-output (out)
		 (fast-io:fast-write-sequence version out)
		 ;; struct {
		 ;; uint32 gmt_unix_time;
		 ;; opaque random_bytes[28];
		 ;;          } Random;
		 ;; A ClientHello after a HelloRetryRequest keeps the random
		 (unless (and client-random (slot-value session 'hello-retry-request))
		   (setf client-random (get-random-octets 32)))
		 (fast-io:fast-write-sequence client-random out)
		 ;; opaque SessionID<0..32>;
		 (cond ((and (tls13-enabled-p) (not (renegotiating-p session)))
			;; TLS 1.3 middlebox compatibility mode (RFC 8446
			;; D.4): a non-empty legacy_session_id, the same in a
			;; second ClientHello
			(unless legacy-session-id
			  (setf legacy-session-id (get-random-octets 32)))
			(fast-io:fast-write-byte 32 out)
			(fast-io:fast-write-sequence legacy-session-id out))
		       (resumable
			(let ((session-id (get-session-id)))
			  (fast-io:fast-write-byte (length session-id) out)
			  (fast-io:fast-write-sequence session-id out)))
		       (t
			(fast-io:fast-write-byte 0 out)))
		 ;; uint8 CipherSuite[2]
		 ;; CipherSuite cipher_suites<2..2^16-2>;
		 (let ((suites (cat-vectors (if (and (tls13-enabled-p)
						     (not (renegotiating-p session)))
						(tls13-cipher-suite-octets)
						(make-octet-vector :length 0))
					    (if (tls12-enabled-p)
						ciphers
						(make-octet-vector :length 0)))))
		   (fast-io:fast-write-sequence
		    (integer-to-octets (length suites) 2) out)
		   (fast-io:fast-write-sequence suites out))
		 ;; CompressionMethod compression_methods<1..2^8-1>
		 ;; NULL compression
		 (fast-io:fast-write-sequence (fast-io:octets-from #(1 0)) out)
		 ;; Extension extensions<0..2^16-1>
		 (let* ((extensions
			  (fast-io:with-fast-output (ext)
			    ;; Create extensions here
			    ;; TLS 1.3: supported_versions, key_share, cookie
			    (when (and (tls13-enabled-p) (not (renegotiating-p session)))
			      (fast-io:fast-write-sequence
			       (create-tls13-client-hello-extensions session) ext))
			    ;; Secure renegotiation (RFC 5746)
			    (when (tls12-enabled-p)
			      (fast-io:fast-write-sequence
			       (create-renegotiation-info
				(if (renegotiating-p session)
				    client-verify-data
				    (make-octet-vector :length 0)))
			       ext))
			    ;; Signature algorithms we accept
			    (fast-io:fast-write-sequence
			     (create-signature-algorithms) ext)
			    ;; ECDHE curves and point format
			    (fast-io:fast-write-sequence
			     (create-supported-groups) ext)
			    (fast-io:fast-write-sequence
			     (create-ec-point-formats) ext)
			    ;; SNI
			    (when peer-dns-name
			      (fast-io:fast-write-sequence
			       (create-sni peer-dns-name) ext))
			    ;; CertificateStatusRequest
			    
			    ;; Other extensions
			    ))
			(ext-len (length extensions)))
		   (when (plusp ext-len)
		     (fast-io:fast-write-sequence
		      (integer-to-octets ext-len 2) out)
		     (fast-io:fast-write-sequence extensions out))))))
      (let ((client-hello (add-handshake-header +client-hello+ msg)))
	;; Kept for a HelloRetryRequest's transcript
	(unless client-hello-octets
	  (setf client-hello-octets client-hello))
	(send session +handshake+ client-hello)))))


(defun parse-cipher-suite (cipher-suite session)
  (with-slots (server-random key-exchange-method authentication-method encryption-algorithm
	       cipher-mode mac-algorithm block-size cipher-type mac-key-length
	       enc-key-length record-iv-length prf-algorithm fixed-iv-length) session
    ;; Start afresh: this may be a renegotiation to a different suite
    (setf key-exchange-method nil authentication-method nil
	  encryption-algorithm nil cipher-mode nil cipher-type nil
	  mac-algorithm nil block-size 0 mac-key-length 0
	  enc-key-length 0 record-iv-length 0 fixed-iv-length 0
	  prf-algorithm (if (find cipher-suite +sha384-prf-suites+ :test #'equalp)
			    :sha384
			    :sha256))
    (cond
      ;; Define the key exchange method
      ((find cipher-suite +rsa-key-exchange-suites+ :test #'equalp)
       (setf key-exchange-method :rsa))
      ((find cipher-suite +dh-key-exchange-suites+ :test #'equalp)
       (setf key-exchange-method :dh))
      ((find cipher-suite +dhe-key-exchange-suites+ :test #'equalp)
       (setf key-exchange-method :dhe))
      ((find cipher-suite +ecdhe-key-exchange-suites+ :test #'equalp)
       (setf key-exchange-method :ecdhe)))
    ;; Define the authentication method
    (cond
      ((find cipher-suite +rsa-authentication-suites+ :test #'equalp)
       (setf authentication-method :rsa))
      ((find cipher-suite +dss-authentication-suites+ :test #'equalp)
       (setf authentication-method :dsa))
      ((find cipher-suite +anon-authentication-suites+ :test #'equalp)
       (setf authentication-method :anon))
      ((find cipher-suite +ecdsa-authentication-suites+ :test #'equalp)
       (setf authentication-method :ecdsa)))
    ;; Define the bulk encryption algorithm
    (cond
      ((find cipher-suite +null-encryption-suites+ :test #'equalp)
       (setf encryption-algorithm :null)
       (setf cipher-type :stream))
      ((find cipher-suite +rc4-encryption-suites+ :test #'equalp)
       (setf encryption-algorithm :rc4)
       (setf enc-key-length 16)
       (setf cipher-type :stream))
      ((find cipher-suite +3des-encryption-suites+ :test #'equalp)
       (setf encryption-algorithm :3des)
       (setf enc-key-length 24)
       (setf record-iv-length 8)
       (setf block-size 8)
       (setf cipher-type :block))
      ((find cipher-suite +aes-encryption-suites+ :test #'equalp)
       (setf encryption-algorithm :aes)
       (setf cipher-type :block)
       (setf record-iv-length 16)
       (setf block-size 16)
       (cond ((find cipher-suite +aes-128-ciphers+ :test #'equalp)
	      (setf enc-key-length 16))
	     ((find cipher-suite +aes-256-ciphers+ :test #'equalp)
	      (setf enc-key-length 32)))))
    (cond
      ((find cipher-suite +cbc-mode-ciphers+ :test #'equalp)
       (setf cipher-mode :cbc))
      ((find cipher-suite +gcm-mode-ciphers+ :test #'equalp)
       (setf cipher-mode :gcm
	     cipher-type :aead
	     block-size 0
	     record-iv-length +aead-explicit-nonce-length+
	     fixed-iv-length 4)))
    ;; Mac algorithm
    (cond
      ((find cipher-suite +md5-ciphers+ :test #'equalp)
       (setf mac-algorithm :md5)
       (setf mac-key-length 16))
      ((find cipher-suite +sha1-ciphers+ :test #'equalp)
       (setf mac-algorithm :sha1)
       (setf mac-key-length 20))
      ((find cipher-suite +sha256-ciphers+ :test #'equalp)
       (setf mac-algorithm :sha256)
       (setf mac-key-length 32))
      ((find cipher-suite +sha384-ciphers+ :test #'equalp)
       (setf mac-algorithm :sha384)
       (setf mac-key-length 48)))))

(defun cipher-suite-supported-p (cs session)
  (with-slots (ciphers) session
    (loop
      with cs0 = (aref cs 0)
      with cs1 = (aref cs 1)
      with len = (length ciphers)
      for a from 0 below len by 2
      for b from 1 below len by 2
      when (and (= cs0 (aref ciphers a))
		(= cs1 (aref ciphers b)))
	do (return t))))

(defmethod handle-handshake (buffer session (type (eql :client-hello)))
  (with-slots (client-random resumable session-id cipher-suite hello-version
	       secure-renegotiation client-verify-data extensions-data) session
    (with-specification-map ((version 2)
			     (random 32)
			     (session_id (0 32))
			     (cipher-suites (2 65534))
			     (compression-methods (1 255))
			     (extensions (0 65535)))
      (subseq buffer 4)
      (error 'exception
	     :log "Malformed ClientHello"
	     :alert :decode-error)
      ;; TLS 1.3 if the client offers it and we support it
      (when (and (tls13-enabled-p)
		 (not (renegotiating-p session))
		 (tls13-offered-p (parse-hello-extensions extensions)))
	(return-from handle-handshake
	  (handle-tls13-client-hello session buffer random session_id cipher-suites
				     compression-methods extensions)))
      (unless (tls12-enabled-p)
	(error 'exception
	       :log "Client does not support TLS 1.3"
	       :alert :protocol-version))
      (setf (slot-value session 'protocol-version) :tls1.2)
      (setf hello-version (make-octet-vector :initial-contents version))
      (setf client-random random)
      (unless (evenp (length cipher-suites))
	(error 'exception
	       :log "Malformed ClientHello"
	       :alert :decode-error))
      (let* ((groups (let ((ext (assoc 10 (parse-hello-extensions extensions))))
		       (if ext
			   (parse-supported-groups-extension (cdr ext))
			   :default)))
	     ;; Our preferred curve among the client's; without a
	     ;; supported_groups extension, assume P-256 (RFC 8422 4)
	     (curve (if (eql groups :default)
			:secp256r1
			(find-if (lambda (curve) (member curve groups))
				 *named-curves*)))
	     (cs (loop for i from 0 to (- (length cipher-suites) 2) by 2
		       for suite = (subseq cipher-suites i (+ 2 i))
		       when (and (cipher-suite-supported-p suite session)
				 ;; ECDHE needs a curve in common
				 (or curve
				     (not (find suite +ecdhe-key-exchange-suites+
						:test #'equalp))))
			 return suite)))
	(setf (slot-value session 'named-curve) curve)
	(unless cs
	  (error 'exception
		 :log "Handshake failure: Client's ciphersuites are not supported/enabled."
		 :alert :handshake-failure))
	(setf cipher-suite cs)
	(parse-cipher-suite cs session))
      (when resumable
	(setf session-id (subseq session_id 0)))
      ;; Ignore compression methods field
      compression-methods
      ;; Extensions: signature_algorithms and secure renegotiation
      ;; (RFC 5746). Others are ignored for now.
      (let* ((hello-extensions (parse-hello-extensions extensions))
	     (signature-algorithms (assoc 13 hello-extensions))
	     (ri (assoc +renegotiation-info+ hello-extensions))
	     (scsv (loop for i from 0 to (- (length cipher-suites) 2) by 2
			thereis (equalp (subseq cipher-suites i (+ 2 i))
					+TLS_EMPTY_RENEGOTIATION_INFO_SCSV+))))
	(flet ((fail (why)
		 (error 'exception :log why :alert :handshake-failure)))
	  (cond ((renegotiating-p session)
		 (when scsv
		   (fail "SCSV in a renegotiation ClientHello"))
		 (unless (and ri (renegotiation-info-matches-p
				  (cdr ri) client-verify-data))
		   (fail "Client's renegotiation_info does not match the previous handshake")))
		((or ri scsv)
		 (when (and ri (not (renegotiation-info-matches-p
				     (cdr ri) (make-octet-vector :length 0))))
		   (fail "Non-empty renegotiation_info in an initial ClientHello"))
		 (setf secure-renegotiation t))
		(t
		 (setf secure-renegotiation nil))))
	(setf (supported-signature-algorithms extensions-data)
	      (if signature-algorithms
		  (parse-signature-algorithms-extension (cdr signature-algorithms))
		  :default))))))

(defmethod handle-handshake (buffer session (type (eql :server-key-exchange)))
  (with-slots (key-exchange-method authentication-method
	       client-random pub-key server-random dh-params dh-Y
	       named-curve ecdh-peer-public-value) session
    (cond ((eql key-exchange-method :ecdhe)
	   ;; ServerECDHParams, then the signature over them
	   (let* ((body (subseq buffer 4))
		  (length (length body)))
	     (flet ((malformed ()
		      (error 'exception
			     :log "Malformed ServerECDHParams in ServerKeyExchange"
			     :alert :decode-error)))
	       (unless (>= length 4) (malformed))
	       (unless (= (aref body 0) 3)
		 (error 'exception
			:log "ServerKeyExchange: only named curves are supported"
			:alert :handshake-failure))
	       (let ((curve (decode-named-curve (octets-to-integer body :start 1 :end 3)))
		     (params-end (+ 4 (aref body 3))))
		 (unless (and curve (member curve *named-curves*))
		   (error 'exception
			  :log "Server chose a curve we did not offer"
			  :alert :illegal-parameter))
		 (with-specification-map ((algorithm 2)
					  (signature (0 65535)))
		   (if (< params-end length) (subseq body params-end) (malformed))
		   (malformed)
		   (unless (verify-signed-params session (subseq body 0 params-end)
						 algorithm signature)
		     (error 'exception
			    :log "Signature verification of ServerECDHParams failed"
			    :alert :decrypt-error))
		   (setf named-curve curve
			 ecdh-peer-public-value (subseq body 4 params-end)))))))
	  ((and (eql key-exchange-method :dh)
		(eql authentication-method :anon))
	   (with-specification-map ((dh_p  (1 65535))
				    (dh_g  (1 65535))
				    (dh_Ys  (1 65535)))
	     (subseq buffer 4)
	     (error 'exception
		    :log "Malformed ServerDHParams in ServerKeyExchange"
		    :alert :decode-error)
	     (setf dh-params (generate-dh-params
			      :p (octets-to-integer dh_p)
			      :g (octets-to-integer dh_g)))
	     (setf dh-Y (octets-to-integer dh_Ys))))
	  ((and (eql key-exchange-method :dhe)
		(find authentication-method '(:rsa :dsa)))
	   (with-specification-map ((dh_p  (1 65535))
				    (dh_g  (1 65535))
				    (dh_Ys  (1 65535))
				    (algorithm 2)
				    (signature (0 65535)))
	     
	     (subseq buffer 4)
	     (error 'exception
		    :log "Malformed ServerDHParams in ServerKeyExchange"
		    :alert :decode-error)
	     ;; Verify the signature
	     (unless (verify-signed-params
		      session
		      (cat-vectors (integer-to-octets (length dh_p) 2)
				   dh_p
				   (integer-to-octets (length dh_g) 2)
				   dh_g
				   (integer-to-octets (length dh_Ys) 2)
				   dh_Ys)
		      algorithm signature)
	       (error 'exception
		      :log "Signature verification of ServerDHParams failed"
		      :alert :decrypt-error))
	     (let ((p (octets-to-integer dh_p))
		   (g (octets-to-integer dh_g)))
	       (check-dh-params p g)
	       (setf dh-params (generate-dh-params :p p :g g)))
	     (setf dh-Y (octets-to-integer dh_Ys))
	     (check-dh-public-value dh-params dh-Y)))
	  (t
	   (error 'exception
		  :log "Unexpected handshake message: serverKeyExchange"
		  :alert :unexpected-message)))))

(defmethod handle-handshake (buffer session (type (eql :finished)))
  (with-slots (role master-secret handshake-messages state prf-algorithm
	       client-verify-data server-verify-data) session
    (let* ((label (if (eql role :client) "server finished" "client finished"))
	   (verify-data
	     (prf master-secret label
		  (ironclad:digest-sequence prf-algorithm handshake-messages)
		  12 prf-algorithm)))
      (unless (timing-independent-compare verify-data (subseq buffer 4))
	(error 'exception
	       :log "Invalid verify-data in finished message"
	       :alert :decrypt-error))
      ;; Kept for renegotiation_info (RFC 5746)
      (if (eql role :client)
	  (setf server-verify-data verify-data)
	  (setf client-verify-data verify-data))
      ;; Success, connection is now open
      (setf state :open)
      ;; Servers append the client's finished to the handshake-messages
      (when (eql role :server)
        (setf handshake-messages
	      (cat-vectors handshake-messages buffer))))))

(defmethod handle-handshake (buffer session (type (eql :certificate-request)))
  (with-slots (handshake-stage
	       certificate-requested requested-cert-type supported-sig-algos) session
    (setf certificate-requested t)
    (with-specification-map ((certificate-types (1 255))
			     (supported-signature-algorithms (0 65535))
			     (certificate-authorities (0 65535)))
      (subseq buffer 4)
      (error 'exception
	     :log "Malformed CertificateRequest message"
	     :alert :decode-error)
      ;; Unknown certificate types and signature algorithms are skipped
      (setf requested-cert-type
	    (loop
	      for i across certificate-types
	      for type = (case i
			   (1 :rsa-sign) (2 :dss-sign) (3 :rsa-fixed-dh)
			   (4 :dss-fixed-dh) (64 :ecdsa-sign) (65 :rsa-fixed-ecdh)
			   (66 :ecds-fixed-ecdh))
	      when type collect type))
      (setf supported-sig-algos
	    (decode-signature-algorithms (or supported-signature-algorithms #())))
      (when certificate-authorities
	;; TODO parse this field
	(format t "~&Auth: ~S~%" certificate-authorities)))))

(defmethod handle-handshake (buffer session (type (eql :server-hello-done)))
  ;; Nothing useful here
  buffer session)

(defmethod handle-handshake (buffer session (type (eql :certificate)))
  (with-slots (role require-authentication-p) session
    (and (eql role :server)
	 require-authentication-p
	 (< (length buffer) 8)
	 (error 'exception
		:log "Client sent an empty certificate."
		:alert :handshake-failure)))
  (unless (> (length buffer) 8)
    (error 'exception
	   :log "Malformed certificate message"
	   :alert :decode-error))
  ;; Convert each certificate to an x509 hash-table
  (let* ((raw-certificates (make-array 0 :element-type 'hash-table
					 :adjustable t :fill-pointer 0))
	 certificates)
    (handler-case
	(fast-io:with-fast-input (certs-stream buffer nil 7)
	  (loop
	    while (< (fast-io:buffer-position certs-stream) (length buffer))
	    with length-octets = (fast-io:make-octet-vector 3)
	    for index upfrom 0
	    for length = (progn
			   (fast-io:fast-read-sequence length-octets certs-stream)
			   (octets-to-integer length-octets))
	    for cert = (fast-io:make-octet-vector length)
	    do
	       (fast-io:fast-read-sequence cert certs-stream)
	       (vector-push-extend cert raw-certificates)))
      (end-of-file nil
	(error 'exception
	       :log "Invalid encoding of certificate message"
	       :alert :decode-error)))
    (when (> (length raw-certificates) *max-certificate-chain-length*)
      (error 'exception
	     :log "Peer sent a certificate chain of more than maximum allowed (20)"
	     :alert :decode-error))
    (setf certificates (make-array (length raw-certificates)
				   :element-type 'hash-table))
    (loop for index upfrom 0 below (length certificates)
	  for cert = (aref raw-certificates index)
	  do
	     (setf (aref certificates index)
		   (handler-case
		       (x509-decode cert)
		     (x509-decoding-error (err)
		       (error 'exception
			      :log (format nil "Error parsing certificate: ~A" (text err))
			      :alert :bad-certificate)))))
    (unless (validate session certificates)
      (error 'exception
	     :log "Certificate path validation failed"
	     :alert :bad-certificate))
    ;; Parse the primary certificate, the first one in the chain, retrieve the public key)
    (let* ((certificate (tbs-certificate (aref certificates 0)))
	   (extensions (extensions certificate))
	   (alt-names (subject-alternative-name extensions))
	   (dns-names (loop
			for name in alt-names
			when (eql (car name) :dns-name)
			  collect (cdr name)))
	   (ip-addresses (loop
			   for name in alt-names
			   when (eql (car name) :ip-address)
			     collect (cdr name)))
	   (subject-pki (subject-pki certificate))
	   (subject-pk-algorithm (getf subject-pki :algorithm-identifier))
	   (subject-pk (getf subject-pki :subject-public-key)))
      (with-slots (role key-exchange-method
		   authentication-method remote-certificate-type
		   dh-params dh-Y pub-key
		   peer-ip-addresses peer-dns-name) session
	;; Verify the right kind of certificate was sent
	(setf remote-certificate-type (first subject-pk-algorithm))
	;; A server's certificate must suit the negotiated suite: an RSA,
	;; DSA or ECDSA key for those signature methods (static DH suites
	;; use a DH certificate)
	(when (and (eql role :client)
		   (member authentication-method '(:rsa :dsa :ecdsa))
		   (not (eql key-exchange-method :dh))
		   (not (eql remote-certificate-type authentication-method)))
	  (error 'exception
		 :log (format nil "Server sent a ~A certificate for a ~A cipher suite"
			      remote-certificate-type authentication-method)
		 :alert :unsupported-certificate))
	(case remote-certificate-type
	  (:rsa
	   (setf pub-key
		 (ironclad:make-public-key :rsa :n (getf subject-pk :modulus)
						:e (getf subject-pk :public-exponent))))
	  (:dsa
	   ;; Domain parameters are in the AlgorithmIdentifier
	   (let ((parameters (cdr subject-pk-algorithm)))
	     (setf pub-key
		   (ironclad:make-public-key :dsa
					     :p (getf parameters :dsa-p)
					     :q (getf parameters :dsa-q)
					     :g (getf parameters :dsa-g)
					     :y (getf subject-pk :dsa-public-key)))))
	  (:ecdsa
	   (setf pub-key
		 (or (make-ecdsa-public-key (getf (cdr subject-pk-algorithm) :named-curve)
					    (getf subject-pk :ec-point))
		     (error 'exception
			    :log "Unsupported curve or invalid point in the certificate's EC key"
			    :alert :unsupported-certificate))))
	  (:dh
	   ;; TODO support for parameter l (prime-length)
	   (setf dh-params (generate-dh-params :p (getf subject-pk :dh-P)
					       :g (getf subject-pk :dh-G)))
	   (setf dh-Y (getf subject-pk :dh-Y))))
	;; Ensure the subject and subjectAltNames match
	(when peer-dns-name
	  (unless dns-names
	    (error 'exception
		   :log "Server does not identify its domain name in its certificate"
		   :alert :bad-certificate))
	  (unless (some (lambda (arg)
			  (dns-match-p arg peer-dns-name))
			dns-names)
	    (error 'exception
		   :log "DNS mismatch"
		   :alert :bad-certificate)))
	(when peer-ip-addresses
	  (unless ip-addresses
	    (error 'exception
		   :log "Server does not identify its IP in its certificate"
		   :alert :bad-certificate))
	  ;; Peer IPs may be given as lists or vectors of octets; the
	  ;; certificate's are octet vectors. Any single match suffices.
	  (unless (some (lambda (cert-ip)
			  (some (lambda (peer-ip)
				  (equalp cert-ip (coerce peer-ip 'vector)))
				peer-ip-addresses))
			ip-addresses)
	    (error 'exception
		   :log "IP address mismatch"
		   :alert :bad-certificate)))))))

;; Define the encryption key size
;; 			  Key      IV   Block
;; Cipher        Type    Material  Size  Size
;; ------------  ------  --------  ----  -----
;; NULL          Stream      0       0    N/A
;; RC4_128       Stream     16       0    N/A
;; 3DES_EDE_CBC  Block      24       8      8
;; AES_128_CBC   Block      16      16     16
;; AES_256_CBC   Block      32      16     16
;; 
;; MAC       Algorithm    mac_length  mac_key_length
;; --------  -----------  ----------  --------------
;; NULL      N/A              0             0
;; MD5       HMAC-MD5        16            16
;; SHA       HMAC-SHA1       20            20
;; SHA256    HMAC-SHA256     32            32

(defmethod handle-handshake (buffer session (type (eql :server-hello)))
  (with-slots (server-random resumable session-id secure-renegotiation
	       client-verify-data server-verify-data) session
    (with-specification-map ((version 2)
			     (random 32)
			     (session_id (0 32))
			     (cipher-suite 2)
			     (compression-method 1)
			     (extensions (0 65535)))
      (subseq buffer 4)
      (error 'exception
	     :log "Malformed ServerHello message"
	     :alert :decode-error)
      ;; TLS 1.3, or a HelloRetryRequest
      (let ((selected (tls13-selected-version extensions)))
	(when selected
	  (unless (and (= selected #x0304) (tls13-enabled-p)
		       (not (renegotiating-p session)))
	    (error 'exception
		   :log "Server selected a version we did not offer"
		   :alert :illegal-parameter))
	  (return-from handle-handshake
	    (handle-tls13-server-hello session random session_id cipher-suite
				       compression-method extensions))))
      (unless (and (tls12-enabled-p) (equalp version #(3 3)))
	(error 'exception
	       :log (format nil "Unsupported protocol version ~S" version)
	       :alert :protocol-version))
      ;; A server that supports TLS 1.3 marks the random of a downgraded
      ;; handshake (RFC 8446 4.1.3)
      (when (and (tls13-enabled-p) (not (renegotiating-p session))
		 (tls13-downgrade-sentinel-p random))
	(error 'exception
	       :log "Downgrade from TLS 1.3 detected"
	       :alert :illegal-parameter))
      (setf (slot-value session 'protocol-version) :tls1.2)
      (setf server-random (subseq random 0))
      (when resumable
	(setf session-id (subseq session_id 0)))
      (unless (and (cipher-suite-supported-p cipher-suite session)
		   (not (tls13-cipher-suite-p cipher-suite)))
	(error 'exception
	       :log "Server selected a cipher suite we did not offer"
	       :alert :illegal-parameter))
      (parse-cipher-suite cipher-suite session)
      ;; Secure renegotiation (RFC 5746). Other extensions are ignored
      ;; for now.
      (let ((ri (assoc +renegotiation-info+
		       (parse-hello-extensions extensions))))
	(flet ((fail (why)
		 (error 'exception :log why :alert :handshake-failure)))
	  (cond ((renegotiating-p session)
		 ;; We only renegotiate when secure renegotiation was agreed
		 (unless (and ri (renegotiation-info-matches-p
				  (cdr ri)
				  (cat-vectors client-verify-data
					       server-verify-data)))
		   (fail "Server's renegotiation_info does not match the previous handshake")))
		(ri
		 (unless (renegotiation-info-matches-p
			  (cdr ri) (make-octet-vector :length 0))
		   (fail "Non-empty renegotiation_info in an initial ServerHello"))
		 (setf secure-renegotiation t))
		(*allow-legacy-server-connect*
		 (setf secure-renegotiation nil))
		(t
		 (fail "Server does not support secure renegotiation (RFC 5746)")))))
      ;; TODO: Parse compression field
      (values version compression-method extensions))))

(defgeneric get-record (session))

(defmethod get-record ((session session))
  (handler-case
      (with-slots
	    (io-stream input-stream role handshake-messages
	     version state
	     sequence-number-read session-read-state) session
	(let* ((stream (or io-stream input-stream))
	       (content-type (read-byte stream))
	       (record-version (get-sequence stream 2))
	       (length (stream-octets-to-integer stream 2))
	       (fragment (cond ((> length *max-fragment-length*)
				(error 'exception
				       :log (format nil "Record overflow. Length: ~A" length)
				       :alert :record-overflow))
			       (t
				(get-sequence stream length)))))
	  ;; TLS 1.3 middlebox compatibility mode: ChangeCipherSpec records
	  ;; during the handshake are ignored (RFC 8446 5)
	  (when (and (eql (slot-value session 'protocol-version) :tls1.3)
		     (= content-type +change-cipher-spec+))
	    (unless (and (eql state :connecting) (equalp fragment #(1)))
	      (error 'exception
		     :log "Unexpected ChangeCipherSpec"
		     :alert :unexpected-message))
	    (return-from get-record (get-record session)))
	  (if (eql :encrypted session-read-state)
	      (multiple-value-bind (content inner-type)
		  (ciphertext-to-compressed session content-type fragment)
		(setf fragment content)
		(when inner-type
		  (setf content-type inner-type))))
	  ;; Incf the sequence number
	  (incf sequence-number-read)
	  ;; If an alert is received while connecting, signal an error
	  (when (and (eql state :connecting)
		     (= content-type +alert+))
	    (error 'tls-error
		   :text (alert-record-to-text fragment)))
	  (values content-type fragment version)))
    (stream-error ()
      (error 'tls-stream-error))))

(defun get-change-cipher-spec (session)
  (multiple-value-bind (content-type content) (get-record session)
    (switch (content-type :test #'=)
	    (+alert+
	     (error 'tls-error :text (alert-record-to-text content)))
	    (+change-cipher-spec+
	     (with-slots (sequence-number-read session-read-state
			  read-state pending-read-state handshake-buffer) session
	       ;; Handshake messages must not span a change of keys
	       (when (plusp (length handshake-buffer))
		 (error 'exception
			:log "ChangeCipherSpec received in the middle of a handshake message"
			:alert :unexpected-message))
	       (unless (equalp content #(1))
		 (error 'exception
			:log "Malformed ChangeCipherSpec"
			:alert :decode-error))
	       (unless pending-read-state
		 (error 'exception
			:log "ChangeCipherSpec received before keys were negotiated"
			:alert :unexpected-message))
	       (setf read-state pending-read-state
		     pending-read-state nil
		     session-read-state :encrypted
		     sequence-number-read 0)))
	    (otherwise
	     (error 'exception
		    :log "Unexpected record type, expected ChangeCiperSpec"
		    :alert :unexpected-message)))))

(defun reassemble-handshake-message (session &optional handshake-fragment)
  "Return the next complete handshake message, header included. Messages
may span records and a record may hold several (RFC 5246 6.2.1), so
octets left over are kept in the session's handshake-buffer.
HANDSHAKE-FRAGMENT is the content of a handshake record the caller has
already read, if any."
  (with-slots (handshake-buffer) session
    (when handshake-fragment
      (setf handshake-buffer (cat-vectors handshake-buffer handshake-fragment)))
    (flet ((buffer-at-least (length)
	     (loop while (< (length handshake-buffer) length)
		   do (multiple-value-bind (content-type content) (get-record session)
			(unless (= content-type +handshake+)
			  (error 'exception
				 :log "Unexpected message. Expected handshake message"
				 :alert :unexpected-message))
			(setf handshake-buffer (cat-vectors handshake-buffer content))))))
      ;; HandshakeType msg_type, uint24 length
      (buffer-at-least 4)
      (let ((length (octets-to-integer handshake-buffer :start 1 :end 4)))
	(when (> length *max-handshake-message-length*)
	  (error 'exception
		 :log (format nil "Handshake message too long: ~D octets" length)
		 :alert :illegal-parameter))
	(buffer-at-least (+ 4 length))
	(prog1 (subseq handshake-buffer 0 (+ 4 length))
	  (setf handshake-buffer (subseq handshake-buffer (+ 4 length))))))))

(defun get-handshake-message (session &optional handshake-fragment)
  (let ((content (reassemble-handshake-message session handshake-fragment)))
    (with-slots (role handshake-stage handshake-messages) session
      (cond ((vectorp handshake-stage)
	     (unless (find (aref content 0) handshake-stage)
	       (error 'exception
		      :log (format nil "~&Unexpected handshake message, expected ~S, received ~S~%" handshake-stage (aref content 0))
		      :alert :unexpected-message)))
	    (t
	     (unless (= (aref content 0) handshake-stage)
	       (unless (find (aref content 0) handshake-stage)
		 (error 'exception
			:log (format nil "~&Unexpected handshake message, expected ~S, received ~S~%" handshake-stage (aref content 0))
			:alert :unexpected-message)))))
      ;; Call handshake handler
      (handle-handshake
       content session
       (switch ((aref content 0) :test #'=)
	       (+hello-request+ :hello-request)
	       (+client-hello+ :client-hello)
	       (+server-hello+ :server-hello)
	       (+server-hello-done+ :server-hello-done)
	       (+certificate+ :certificate)
	       (+server-key-exchange+ :server-key-exchange)
	       (+certificate-request+ :certificate-request)
	       (+certificate-verify+ :certificate-verify)
	       (+client-key-exchange+ :client-key-exchange)
	       (+finished+ :finished)
	       (otherwise
		(error 'exception
		       :log "Unknown handshake message"
		       :alert :decode-error))))
      ;; Except for hello_request and finished messages in TLS 1.2,
      ;; concatenate to handshake-messages
      (when (or (eql (slot-value session 'protocol-version) :tls1.3)
		(and (/= (aref content 0) +finished+)
		     (/= (aref content 0) +hello-request+)))
	(setf handshake-messages
	      (cat-vectors handshake-messages content))))))

(defun get-application-data (session eof-error-p eof-value)
  "Get application data, take care of renegotiation transparently"
  (with-slots (role state handshake-messages handshake-stage
	       secure-renegotiation) session
    (tagbody
     try-again
       (if (eql state :closed)
	   (if eof-error-p (error 'end-of-file)
	       (return-from get-application-data eof-value))
	   (multiple-value-bind (content-type content) (get-record session)
	     (switch (content-type :test #'=)
		     (+handshake+
		      (cond ((eql (slot-value session 'protocol-version) :tls1.3)
			     ;; NewSessionTicket, KeyUpdate (RFC 8446 4.6)
			     (tls13-post-handshake session content)
			     (go try-again))
			    ((and (= (aref content 0) +hello-request+)
				  (eql role :client))
			     (if secure-renegotiation
				 (initiate-connection session)
				 ;; RFC 5746: don't renegotiate insecurely
				 (send-alert session :warning :no-renegotiation))
			     (go try-again))
			    ((and (= (aref content 0) +client-hello+)
				  (eql role :server))
			     (cond (secure-renegotiation
				    (setf handshake-stage +client-hello+)
				    (setf content (get-handshake-message session content))
				    (initiate-connection session :skip-hello t))
				   (t
				    ;; RFC 5746: don't renegotiate insecurely
				    (send-alert session :warning :no-renegotiation)))
			     (go try-again))
			    (t
			     (error 'exception
				    :log "Unexpected record, expected ApplicationData"
				    :alert :unexpected-message))))
		     (+alert+
		      (cond
			((= +close-notify+ (aref content 1))
			 (send-alert session :warning :close-notify)
			 (setf state :closed)
			 (if eof-error-p
			     (error 'end-of-file)
			     (return-from get-application-data eof-value)))
			((or (= +fatal+ (aref content 0))
			     ;; In TLS 1.3 every alert but close_notify ends
			     ;; the connection (RFC 8446 6)
			     (eql (slot-value session 'protocol-version) :tls1.3))
			 (setf state :closed)
			 (error 'tls-error :text (alert-record-to-text content)))
			(t
			 (warn (alert-record-to-text content)))))
		     (+application-data+
		      (return-from get-application-data content))
		     (otherwise
		      (error 'exception
			     :log "Unexpected record, expected ApplicationData"
			     :alert :unexpected-message))))))))

(defgeneric initiate-connection (session &key))

(defmethod initiate-connection ((session client-session) &key)
  "Attempt a handshake as a client"
  (with-slots
	(handshake-stage
	 state key-exchange-method priv-key
	 authentication-method certificate
	 certificate-requested handshake-messages)
      session
    (send-handshake session :client-hello)
    ;; Get the server hello
    (setf handshake-stage +server-hello+)
    (get-handshake-message session)
    (when (eql (slot-value session 'protocol-version) :tls1.3)
      (return-from initiate-connection (tls13-client-handshake session)))
    
    ;; Get the server certificate if the key exchange method is not DH-anon
    (cond ((eql authentication-method :anon)
	   (setf handshake-stage +server-hello+))
	  (t
	   (setf handshake-stage +certificate+)
	   (unless (eql authentication-method :anon) (get-handshake-message session))))
    
    ;; Get the Server Key Exchange message if DHE_DSS DHE_RSA or DH_anon
    (when (or (and (member key-exchange-method '(:dhe :ecdhe))
		   (find authentication-method '(:dsa :rsa :ecdsa)))
	      (and (eql key-exchange-method :dh)
		   (eql authentication-method :anon)))
      (setf handshake-stage +server-key-exchange+)
      (get-handshake-message session))
    ;; Get the server hello done or certificateRequest
    (setf handshake-stage (vector +server-hello-done+ +certificate-request+))
    (get-handshake-message session)
    ;; If it was a certificateRequest, get the serverHelloDone
    (when certificate-requested
      (get-handshake-message session))
    ;; If a session certificate was requested, send it
    (when certificate-requested
      (send-handshake session :client-certificate))
    ;; Send the clientKeyExchange
    (send-handshake session :client-key-exchange)
    ;; Send the certificateVerify
    (and certificate-requested
	 certificate
	 (unless (eql (first
		       (getf (subject-pki (tbs-certificate (x509-decode (first certificate))))
			     :algorithm-identifier))
		      :dh)
	   (send-handshake session :certificate-verify)))
    ;; We have everything we need now to generate keying material
    (gen-key-material session)
    ;; Send the changeCipherText
    (send-change-cipher-spec session)
    ;; Send the session finished
    (send-handshake session :finished)
    ;; Get the remote ChangeCipherSpec
    (get-change-cipher-spec session)
    ;; Get the finished message
    (setf handshake-stage +finished+)
    (get-handshake-message session)
    ;; Clean up
    (setf handshake-messages (adjust-array handshake-messages 0))
    
    (format *debug-stream* "~&TLS Session successfully started~%")))

(defmethod initiate-connection ((session server-session) &key skip-hello)
  "Attempt a handshake as a server"
  (with-slots
	(handshake-stage
	 priv-key certificate authenticate-client-p
	 key-exchange-method authentication-method
	 remote-certificate-type handshake-messages)
      session
    ;; Get client hello
    (or skip-hello
	(progn (setf handshake-stage +client-hello+)
	       (get-handshake-message session)))
    (when (eql (slot-value session 'protocol-version) :tls1.3)
      (return-from initiate-connection (tls13-server-handshake session)))
    ;; Send the server hello
    (send-handshake session :server-hello)
    ;; Send the server certificate
    (send-handshake session :certificate)
    ;; Send the Server Key Echange for DHE_DSS, DHE_RSA, and DH_anon
    (when (or (and (member key-exchange-method '(:dhe :ecdhe))
		   (find authentication-method '(:dsa :rsa :ecdsa)))
	      (and (eql key-exchange-method :dh)
		   (eql authentication-method :anon)))
      (send-handshake session :server-key-exchange))
    (when authenticate-client-p
      (send-handshake session :certificate-request))
    
    ;; Send the serverHelloDone
    (send-handshake session :server-hello-done)

    ;; Get the client certificate, if it was requested
    (when authenticate-client-p
      (setf handshake-stage +certificate+)
      (get-handshake-message session))
    
    ;; Get the client key exchange
    (setf handshake-stage +client-key-exchange+)
    (get-handshake-message session)

    ;; Get the certificateVerify
    (when authenticate-client-p
      (unless (and remote-certificate-type
		   (eql key-exchange-method :dh))
	(setf handshake-stage +certificate-verify+)
	(get-handshake-message session)))
    
    ;; We have everything we need now to generate keying material
    (gen-key-material session)
    ;; Get the remote ChangeCipherSpec
    (get-change-cipher-spec session)
    ;; Get the finished message
    (setf handshake-stage +finished+)
    (get-handshake-message session)
    ;; Send the ChangeCipherSpec
    (send-change-cipher-spec session)
    ;; Send the server finished
    (send-handshake session :finished)
    ;; Clean up
    (setf handshake-messages (adjust-array handshake-messages 0))
    
    (format *debug-stream* "~&TLS Session successfully started~%")))

(defun get-private-key (path)
  (let ((private-key-info (load-priv-key (get-contents path))))
    (case (getf private-key-info :private-key-algorithm)
      (:rsa
       (ironclad:make-private-key :rsa :d (getf private-key-info :private-exponent)
				       :n (getf private-key-info :modulus)))
      (:dsa
       ;; Domain parameters are in the AlgorithmIdentifier for PKCS#8,
       ;; inline for the traditional DSA PRIVATE KEY format
       (let ((parameters (getf private-key-info :private-key-parameters)))
	 (flet ((field (name)
		  (or (getf private-key-info name) (getf parameters name))))
	   (ironclad:make-private-key :dsa
				      :p (field :dsa-p)
				      :q (field :dsa-q)
				      :g (field :dsa-g)
				      :x (or (getf private-key-info :dsa-x)
					     (getf private-key-info :dsa-private-exponent))))))
      (:ecdsa
       (make-ecdsa-private-key
	(or (getf private-key-info :named-curve)
	    (getf (getf private-key-info :private-key-parameters) :named-curve))
	(getf private-key-info :ec-private-key)
	(getf private-key-info :ec-point)))
      (:dh
       (getf private-key-info :dh-X))
      (otherwise
       (error "Unsupported private key type in ~A" path)))))

(defun dhparams-from-key-file (path)
  "The DH parameters of a DH private key file, NIL for other key types"
  (let ((pki (load-priv-key (get-contents path))))
    (and (getf pki :dh-P) (getf pki :dh-G)
	 (generate-dh-params :p (getf pki :dh-P)
			     :g (getf pki :dh-G)))))

(defun symbol-to-suite-list (sym)
  (case sym
    (:rsa-ke +rsa-key-exchange-suites+)
    (:dh +dh-key-exchange-suites+)
    (:dhe +dhe-key-exchange-suites+)
    (:ecdhe +ecdhe-key-exchange-suites+)
    (:rsa-auth +rsa-authentication-suites+)
    (:dsa +dss-authentication-suites+)
    (:ecdsa +ecdsa-authentication-suites+)
    (:anon +anon-authentication-suites+)
    (:null +null-encryption-suites+)
    (:rc4 +rc4-encryption-suites+)
    (:3des +3des-encryption-suites+)
    (:aes128 +aes-128-ciphers+)
    (:aes256 +aes-256-ciphers+)
    (:cbc +cbc-mode-ciphers+)
    (:gcm +gcm-mode-ciphers+)
    (:md5 +md5-ciphers+)
    (:sha1 +sha1-ciphers+)
    (:sha256 +sha256-ciphers+)
    (:sha384 +sha384-prf-suites+)
    (otherwise (error "~&Unknown cipher suites symbol ~S~%" sym))))

(defun create-cipher-vector (include exclude &optional authentication-method)
  (when authentication-method
    (when (eql authentication-method :rsa)
      (setf authentication-method :rsa-auth))
    (setf exclude (append exclude
			  (case authentication-method
			    (:dsa
			     (list :rsa-auth :ecdsa))
			    (:rsa-auth
			     (list :dsa :ecdsa))
			    (:ecdsa
			     (list :rsa-auth :dsa))))))
  (let* ((add-suites
	   (loop for sym in include appending (symbol-to-suite-list sym)))
	 (remove-suites
	   (loop for sym in exclude appending (symbol-to-suite-list sym)))
	 (suites
	   (remove-if
	    (lambda (arg) (member arg remove-suites :test #'equal))
	    (remove-duplicates (append *supported-cipher-suites* add-suites)
			       :test #'equal :from-end t)))
	 (vec (fast-io:make-octet-vector (* (length suites) 2)))
	 (len (length vec)))
    (loop
      for suite in suites
      for a from 0 below len by 2
      for b from 1 below len by 2
      do
	 (setf (aref vec a) (aref suite 0))
	 (setf (aref vec b) (aref suite 1)))
    vec))

(defun get-dh-params (path)
  (let ((contents (get-contents path)))
    (when (typep contents 'simple-string)
      (setf contents (first (parse-pem contents)))
      (unless (equalp (car contents) "DH PARAMETERS")
	(error
	 "~&Expected ~S but instead found ~S in ~S~%"
	 "DH PARAMETERS" (car contents) path))
      (setf contents (cdr contents)))
    (setf contents (multiple-value-list (parse-der contents)))
    (unless (and (asn-type-matches-p :sequence contents)
		 (<= 2 (length (second contents)) 3)
		 (every (lambda (arg) (asn-type-matches-p :integer arg))
			(second contents)))
      (error "Could not load DH parameters from ~S" path))
    (destructuring-bind (p g &optional plen) (second contents)
      (declare (ignorable plen))
      (generate-dh-params :p (second p) :g (second g)))))

(defun get-ca-certificates (path)
  (unless (probe-file path)
    (error "File/Directory ~S does not exist" path))
  (flet ((parse-cert (file)
	   (let ((contents (get-contents file)))
	     (cond ((typep contents 'octet-vector)
		    (list (x509-decode contents)))
		   (t
		    (loop
		      with x509 = nil
		      for pem in (parse-pem contents)
		      when (equalp (car pem) "CERTIFICATE")
			do
			   (setf x509
				 (handler-case (x509-decode (cdr pem))
				   (x509-decoding-error (e)
				     (warn "Skipped a certificate from ~S because of an x509 decoding error:~%~A." file (slot-value e 'text)))))
		      when x509 collect x509))))))
    (cond ((plusp (length (file-namestring (truename path))))
	   (parse-cert path))
	  (t
	   (loop
	     for file in (find-certificates path)
	     nconcing (parse-cert file))))))

(defun create-session (role
		       &key certificate private-key ca-certificates
			 io-stream input-stream output-stream
			 include-ciphers exclude-ciphers
			 peer-dns-name peer-ip-addresses)
  (assert (or io-stream
	      (and input-stream output-stream)))
  (assert (and (listp include-ciphers)
	       (listp exclude-ciphers)))
  (ecase role
    (:client
     (or peer-dns-name
	 peer-ip-addresses
	 (error
	  "You must provide either a DNSname of a list of IP addresses of the server."))
     (make-instance 'client-session
		    :role :client
		    :private-key (if private-key
				     (get-private-key private-key))
		    :certificate (if certificate
				     (loop
				       for cert in (parse-pem (get-contents certificate))
				       collecting (cdr cert)))
		    :ca-certificates (if ca-certificates
					 (get-ca-certificates ca-certificates))
		    :io-stream io-stream
		    :input-stream input-stream
		    :output-stream output-stream
		    :ciphers (create-cipher-vector include-ciphers exclude-ciphers)
		    :peer-dns-name peer-dns-name
		    :peer-ip-addresses peer-ip-addresses))
    (:server
     (make-instance 'server-session
		    :io-stream io-stream
		    :input-stream input-stream
		    :output-stream output-stream))))

(defun create-listener-session
    (&key private-key certificate ca-certificates
       include-ciphers exclude-ciphers dh-params
       authenticate-client-p require-authentication-p)
  (let* ((certificates (and certificate
			    (loop
			      for cert in (parse-pem (get-contents certificate))
			      collecting (cdr cert)))))
    (make-instance 'shared-session-slots
		   :private-key (and private-key
				     (get-private-key private-key))
		   :certificate (and certificate
				     certificates)
		   :ca-certificates (and ca-certificates
					 (get-ca-certificates ca-certificates))
		   :ciphers (create-cipher-vector
			     include-ciphers exclude-ciphers
			     (when certificates
			       (first
				(getf (subject-pki
				       (tbs-certificate (x509-decode (first certificates))))
				      :algorithm-identifier))))
		   :dh-params (unless (or (member :dh exclude-ciphers)
					  (member :dhe exclude-ciphers))
				(or (and dh-params
					 (get-dh-params dh-params))
				    (and private-key
					 (dhparams-from-key-file private-key))
				    (generate-dh-params)))
		   :authenticate-client-p (or require-authentication-p
					      authenticate-client-p)
		   :require-authentication-p require-authentication-p)))

(defun request-tunnel (&key certificate private-key ca-certificates
			 io-stream input-stream output-stream
			 include-ciphers exclude-ciphers
			 peer-dns-name peer-ip-addresses)
  "As a client, request a TLS connection from a server"
  (let ((session (create-session
		  :client
		  :certificate certificate
		  :private-key private-key
		  :io-stream io-stream
		  :input-stream input-stream
		  :output-stream output-stream
		  :peer-dns-name peer-dns-name
		  :peer-ip-addresses peer-ip-addresses
		  :exclude-ciphers exclude-ciphers
		  :ca-certificates ca-certificates
		  :include-ciphers include-ciphers)))
    (handler-case (initiate-connection session)
      (exception (err)
	(format t "~&Handshake error: ~A~%" (log-info err))
	(send-alert session :fatal (alert err))
	(return-from request-tunnel)))
    ;; A TLS tunnel has now been established, set the data callback function
    (with-slots (state) session
      (values
       ;; Return a reader function
       (lambda (&key (eof-error-p nil) (eof-value nil))
	 (handler-case
	     (get-application-data session eof-error-p eof-value)
	   (exception (err)
	     (format t "~&TLS error : ~A~%" (log-info err))
	     (send-alert session :fatal (alert err))
	     (error 'tls-error :text (log-info err)))))
       ;; Return the write function, expects an octet vector as the sole argument.
       (lambda (octet-vector)
	 (if (eql state :closed)
	     (error 'stream-error)
	     (send session +application-data+ octet-vector)))
       ;; Close function
       (lambda ()
	 (send-alert session :warning :close-notify)
	 (setf state :closed))))))

(let ((listener-shared-resources))
  (defun initialize-listener (&key certificate private-key ca-certificates
				include-ciphers exclude-ciphers force-reinitialize
				authenticate-client-p require-authentication-p
				dh-params)
    "Initialize a TLS server session with the given arguments. Signals an
error if the listener is already initialized, unless FORCE-REINITIALIZE."
    (cond ((and listener-shared-resources (not force-reinitialize))
	   (error "The listener is already initialized."))
	  (t
	   (setf listener-shared-resources
		 (create-listener-session
		  :certificate certificate
		  :private-key private-key
		  :dh-params dh-params
		  :ca-certificates ca-certificates
		  :authenticate-client-p authenticate-client-p
		  :require-authentication-p require-authentication-p
		  :include-ciphers include-ciphers
		  :exclude-ciphers exclude-ciphers))))
    t))

(defun accept-tunnel (&key io-stream input-stream output-stream)
  "As a server, accept a new connection from a client"
  (let ((new-client-session (create-session :server
					    :io-stream io-stream
					    :input-stream input-stream
					    :output-stream output-stream)))
    (handler-case (initiate-connection new-client-session)
      (exception (err)
	(format *debug-stream* "~&Handshake error: ~A~%" (log-info err))
	(send-alert new-client-session :fatal (alert err))
	(error 'tls-error :text (log-info err))
	(return-from accept-tunnel)))
    (with-slots (state) new-client-session
      (values
       ;; Return a reader function
       (lambda (&key (eof-error-p nil) (eof-value nil))
	 (handler-case
	     (get-application-data new-client-session eof-error-p eof-value)
	   (exception (err)
	     (format *debug-stream* "~&TLS error : ~A~%" (log-info err))
	     (send-alert new-client-session :fatal (alert err))
	     (error 'tls-error :text (log-info err)))))
       ;; Return the write function, expects an octet vector as the sole argument.
       (lambda (octet-vector)
	 (if (eql state :closed)
	     (error 'stream-error)
	     (send new-client-session +application-data+ octet-vector)))
       ;; Close function
       (lambda ()
	 (send-alert new-client-session :warning :close-notify)
	 (setf state :closed))))))
