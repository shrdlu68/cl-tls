;;; Handshake logic exercised with crafted messages: cipher suites, hello
;;; extensions and secure renegotiation (RFC 5746)
(in-package :cl-tls/tests)

(def-suite :handshake :in :cl-tls)
(in-suite :handshake)

(defun offered-suites (&optional include exclude)
  (let ((vector (tls::create-cipher-vector include exclude)))
    (loop for i below (length vector) by 2 collect (subseq vector i (+ i 2)))))

(test default-cipher-suites
  "The default offer starts with ECDHE-GCM and contains no insecure suites"
  (let ((offered (offered-suites)))
    (is (equalp (list (octets #xC0 #x2B) (octets #xC0 #x2F) (octets #xC0 #x2C) (octets #xC0 #x30))
		(subseq offered 0 4)))
    (dolist (insecure (append tls::+anon-authentication-suites+ tls::+null-encryption-suites+
			      tls::+rc4-encryption-suites+ tls::+3des-encryption-suites+))
      (is (not (member insecure offered :test #'equalp))
	  "Insecure suite ~S offered by default" insecure))
    (is (= 9 (count-if (lambda (suite)
			 (member suite (append tls::+3des-encryption-suites+
					       tls::+null-encryption-suites+)
				 :test #'equalp))
		       (offered-suites '(:3des :null))))
	"Insecure suites can be included explicitly")))

(test cipher-suite-parameters
  "Every suite offered by default parses to a complete set of parameters"
  (dolist (suite (offered-suites))
    (let ((session (make-instance 'tls::client-session)))
      (tls::parse-cipher-suite suite session)
      (with-slots (tls::key-exchange-method tls::authentication-method
		   tls::encryption-algorithm tls::enc-key-length tls::cipher-type
		   tls::mac-algorithm tls::prf-algorithm)
	  session
	(is (and tls::key-exchange-method tls::authentication-method
		 tls::encryption-algorithm (plusp tls::enc-key-length) tls::cipher-type
		 (or tls::mac-algorithm (eql tls::cipher-type :aead))
		 tls::prf-algorithm)
	    "Suite ~S: incomplete parameters" suite))))
  (flet ((parameters (suite)
	   (let ((session (make-instance 'tls::client-session)))
	     (tls::parse-cipher-suite suite session)
	     (with-slots (tls::key-exchange-method tls::encryption-algorithm
			  tls::enc-key-length tls::cipher-type tls::mac-algorithm
			  tls::prf-algorithm)
		 session
	       (list tls::key-exchange-method tls::encryption-algorithm tls::enc-key-length
		     tls::cipher-type tls::mac-algorithm tls::prf-algorithm)))))
    (is (equal '(:ecdhe :aes 16 :aead nil :sha256) (parameters (octets #xC0 #x2F))))
    (is (equal '(:ecdhe :aes 32 :aead nil :sha384) (parameters (octets #xC0 #x30))))
    (is (equal '(:ecdhe :aes 32 :block :sha384 :sha384) (parameters (octets #xC0 #x28))))
    (is (equal '(:ecdhe :aes 16 :block :sha1 :sha256) (parameters (octets #xC0 #x13))))
    (is (equal '(:dhe :aes 32 :aead nil :sha384) (parameters (octets #x00 #x9F))))))

;;; Crafted hellos

(defparameter *client-verify-data* (make-array 12 :element-type '(unsigned-byte 8) :initial-element 1))
(defparameter *server-verify-data* (make-array 12 :element-type '(unsigned-byte 8) :initial-element 2))
(defparameter *aes128-sha* (octets 0 #x2F))
(defparameter *scsv* (octets 0 #xFF))

(defun renegotiation-info (data)
  (tls::create-renegotiation-info (octets data)))

(defun extensions (&rest extensions)
  (let ((block (apply #'octets extensions)))
    (if (plusp (length block))
	(octets (tls::integer-to-octets (length block) 2) block)
	(octets))))

(defun server-hello (extensions)
  (tls::add-handshake-header
   tls::+server-hello+
   (octets 3 3 (random-octets 32) 0 *aes128-sha* 0 extensions)))

(defun client-hello (suites extensions)
  (tls::add-handshake-header
   tls::+client-hello+
   (octets 3 3 (random-octets 32) 0 (tls::integer-to-octets (length suites) 2) suites
	   1 0 extensions)))

(defun make-session (class &optional renegotiating)
  "A session of CLASS; if RENEGOTIATING, as after a completed handshake with
secure renegotiation"
  (let ((session (make-instance class :ciphers (tls::create-cipher-vector nil nil))))
    (when renegotiating
      (setf (slot-value session 'tls::client-verify-data) *client-verify-data*
	    (slot-value session 'tls::server-verify-data) *server-verify-data*
	    (slot-value session 'tls::secure-renegotiation) t))
    session))

(defun receive-server-hello (session extensions)
  (outcome (lambda () (tls::handle-handshake (server-hello extensions) session :server-hello))))

(defun receive-client-hello (session suites extensions)
  (outcome (lambda ()
	     (tls::handle-handshake (client-hello suites extensions) session :client-hello))))

(defun secure-renegotiation-p (session)
  (slot-value session 'tls::secure-renegotiation))

(test client-renegotiation-info
  "The client's checks of the server's renegotiation_info"
  (let ((session (make-session 'tls::client-session)))
    (is (eql :ok (receive-server-hello session (extensions (renegotiation-info #())))))
    (is-true (secure-renegotiation-p session)))
  (is (eql :handshake-failure
	   (receive-server-hello (make-session 'tls::client-session)
				 (extensions (renegotiation-info *client-verify-data*))))
      "Non-empty renegotiation_info in an initial handshake")
  (is (eql :handshake-failure
	   (receive-server-hello (make-session 'tls::client-session) (octets)))
      "Server without RFC 5746 support, by default")
  (let ((tls:*allow-legacy-server-connect* t)
	(session (make-session 'tls::client-session)))
    (is (eql :ok (receive-server-hello session (octets))))
    (is-false (secure-renegotiation-p session)))
  ;; Renegotiation
  (is (eql :ok (receive-server-hello
		(make-session 'tls::client-session t)
		(extensions (renegotiation-info (octets *client-verify-data*
							*server-verify-data*))))))
  (dolist (wrong (list (extensions (renegotiation-info *client-verify-data*))
		       (extensions (renegotiation-info #()))
		       (octets)))
    (is (eql :handshake-failure
	     (receive-server-hello (make-session 'tls::client-session t) wrong))
	"Renegotiation accepted with ~S" wrong)))

(test server-renegotiation-info
  "The server's checks of the client's renegotiation_info and SCSV"
  (let ((session (make-session 'tls::server-session)))
    (is (eql :ok (receive-client-hello session *aes128-sha*
				       (extensions (renegotiation-info #())))))
    (is-true (secure-renegotiation-p session)))
  (let ((session (make-session 'tls::server-session)))
    (is (eql :ok (receive-client-hello session (octets *aes128-sha* *scsv*) (octets))))
    (is-true (secure-renegotiation-p session) "SCSV"))
  (let ((session (make-session 'tls::server-session)))
    (is (eql :ok (receive-client-hello session *aes128-sha* (octets))))
    (is-false (secure-renegotiation-p session) "Legacy client"))
  (is (eql :handshake-failure
	   (receive-client-hello (make-session 'tls::server-session) *aes128-sha*
				 (extensions (renegotiation-info *client-verify-data*))))
      "Non-empty renegotiation_info in an initial handshake")
  ;; Renegotiation
  (is (eql :ok (receive-client-hello (make-session 'tls::server-session t) *aes128-sha*
				     (extensions (renegotiation-info *client-verify-data*)))))
  (is (eql :handshake-failure
	   (receive-client-hello (make-session 'tls::server-session t) *aes128-sha*
				 (extensions (renegotiation-info *server-verify-data*)))))
  (is (eql :handshake-failure
	   (receive-client-hello (make-session 'tls::server-session t)
				 (octets *aes128-sha* *scsv*)
				 (extensions (renegotiation-info *client-verify-data*))))
      "SCSV in a renegotiation")
  (is (eql :handshake-failure
	   (receive-client-hello (make-session 'tls::server-session t) *aes128-sha* (octets)))
      "Renegotiation without renegotiation_info"))

(test hello-extension-parsing
  (is (eql :decode-error
	   (receive-server-hello (make-session 'tls::client-session) (octets 0 3 #xff 1 0)))
      "Truncated extension")
  (is (eql :decode-error
	   (receive-server-hello (make-session 'tls::client-session)
				 (extensions (renegotiation-info #()) (renegotiation-info #()))))
      "Duplicate extension")
  (is (eql :ok (receive-server-hello (make-session 'tls::client-session)
				     (extensions (octets #x12 #x34 0 1 9)
						 (renegotiation-info #()))))
      "Unknown extensions are ignored"))

(test server-hello-cipher-suite
  "The client rejects a suite it did not offer"
  (let ((session (make-instance 'tls::client-session
				:ciphers (tls::create-cipher-vector nil nil))))
    (is (eql :illegal-parameter
	     (outcome (lambda ()
			(tls::handle-handshake
			 (tls::add-handshake-header
			  tls::+server-hello+
			  (octets 3 3 (random-octets 32) 0 0 #x3B 0
				  (extensions (renegotiation-info #()))))
			 session :server-hello))))
	"NULL-SHA256 chosen by the server")))

(test client-hello-curve-selection
  "The server picks its preferred curve among the client's, and no ECDHE
suite without one in common"
  (flet ((choose (groups)
	   (let ((session (make-session 'tls::server-session)))
	     (tls::handle-handshake
	      (client-hello (octets #xC0 #x2F 0 #x9E)
			    (extensions (renegotiation-info #())
					(tls::pack-extension
					 :supported-groups
					 (apply #'octets
						(tls::integer-to-octets (* 2 (length groups)) 2)
						(loop for g in groups
						      collect (tls::integer-to-octets g 2))))))
	      session :client-hello)
	     (list (slot-value session 'tls::named-curve)
		   (slot-value session 'tls::cipher-suite)))))
    (is (equalp (list :x25519 (octets #xC0 #x2F)) (choose '(23 29))))
    (is (equalp (list :secp384r1 (octets #xC0 #x2F)) (choose '(24))))
    (is (equalp (list nil (octets 0 #x9E)) (choose '(256)))
	"Only FFDHE groups offered: DHE instead")))

;;; Handshake message reassembly

(defun handshake-message (type length)
  (octets type (tls::integer-to-octets length 3) (random-octets length)))

(defun handshake-records (&rest fragments)
  "Unprotected handshake records with FRAGMENTS as their contents"
  (apply #'octets (mapcar (lambda (fragment) (record tls::+handshake+ fragment)) fragments)))

(defun reading-session (data)
  (make-instance 'tls::client-session
		 :input-stream (make-instance 'fast-io:fast-input-stream :vector data)))

(defun next-message (session)
  (tls::reassemble-handshake-message session))

(test reassembly-is-per-session
  "Octets left over in one session's record are not given to another"
  (let* ((m1 (handshake-message 2 70))
	 (m2 (handshake-message 11 30))
	 (m3 (handshake-message 14 0))
	 (a (reading-session (handshake-records (octets m1 m2))))
	 (b (reading-session (handshake-records m3))))
    (is (equalp m1 (next-message a)))
    (is (equalp m3 (next-message b)))
    (is (equalp m2 (next-message a)))))

(test reassembly-across-records
  (let ((m1 (handshake-message 11 100))
	(m2 (handshake-message 14 0)))
    (is (equalp (list m1 m2)
		(let ((session (reading-session
				(handshake-records (subseq m1 0 2) ; split header
						   (subseq m1 2 54)
						   (octets (subseq m1 54) m2)))))
		  (list (next-message session) (next-message session))))))
  (dolist (split '(1 3 4 5 103))
    (let ((m (handshake-message 11 100)))
      (is (equalp m (next-message (reading-session
				   (handshake-records (subseq m 0 split) (subseq m split)))))
	  "Split at ~D" split)))
  (let ((m (handshake-message 11 70000)))
    (is (equalp m (next-message
		   (reading-session
		    (apply #'handshake-records
			   (loop for start from 0 below (length m) by 16384
				 collect (subseq m start (min (length m) (+ start 16384))))))))
	"A 70000-octet message in five records")))

(test reassembly-errors
  (is (eql :illegal-parameter
	   (outcome (lambda ()
		      (next-message (reading-session
				     (handshake-records (octets 11 #xFF #xFF #xFF)))))))
      "A message longer than the limit")
  (is (eql :unexpected-message
	   (outcome (lambda ()
		      (next-message (reading-session
				     (octets (record tls::+handshake+ (octets 11 0 0 10 1 2))
					     (record tls::+application-data+ (octets 1 2 3))))))))
      "Another record type in the middle of a message")
  (let ((session (reading-session (record tls::+change-cipher-spec+ (octets 1)))))
    (setf (slot-value session 'tls::pending-read-state) (tls::make-cipher-state)
	  (slot-value session 'tls::handshake-buffer) (octets 20 0 0))
    (is (eql :unexpected-message (outcome (lambda () (tls::get-change-cipher-spec session))))
	"ChangeCipherSpec in the middle of a handshake message")))
