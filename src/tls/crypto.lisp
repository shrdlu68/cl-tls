(in-package :cl-tls)
;; P_hash(secret, seed) = HMAC_hash(secret, A(1) + seed) +
;;         	      	  HMAC_hash(secret, A(2) + seed) +
;;                        HMAC_hash(secret, A(3) + seed) + ...
;; A()
;; A(0) = seed
;;       A(i) = HMAC_hash(secret, A(i-1))
(defun p-hash (secret data output-length &optional (digest-algorithm :sha256))
  (let ((output (make-array output-length :element-type 'octet)))
    (loop
      with digest-size = (ironclad:digest-length digest-algorithm)
      for hmac = (ironclad:make-hmac secret digest-algorithm)
	then (reinitialize-instance hmac :key secret)
      for A = (progn
		(ironclad:update-hmac hmac data)
		(ironclad:hmac-digest hmac))
	then (progn
	       (ironclad:update-hmac hmac A)
	       (ironclad:hmac-digest hmac))
      for output-offset = 0 then (+ output-offset digest-size)
      while (< output-offset output-length)
      do
	 (setf hmac (reinitialize-instance hmac :key secret))
	 (ironclad:update-hmac hmac (cat-vectors A data))
	 (replace output (ironclad:hmac-digest hmac) :start1 output-offset))
    output))

(defun prf (secret label seed output-length &optional (digest-algorithm :sha256))
  "The TLS 1.2 PRF. DIGEST-ALGORITHM is SHA-256 unless the cipher suite
specifies otherwise."
  (p-hash secret (cat-vectors (ironclad:ascii-string-to-byte-array label) seed)
	  output-length digest-algorithm))

;; master_secret = PRF(pre_master_secret, "master secret",
;; 				       ClientHello.random + ServerHello.random)
;;                           	       [0..47];
;; key_block = PRF(SecurityParameters.master_secret,
;; 		"key expansion",
;; 		SecurityParameters.server_random +
;; 		SecurityParameters.client_random);

(defstruct (cipher-state (:conc-name cs-))
  "Algorithms and keys protecting the records sent in one direction
(a connection state, RFC 5246 6.1)"
  (encryption-algorithm nil)		;:aes, :3des, :rc4 or :null
  (cipher-mode nil)
  (cipher-type nil)			;:block or :stream
  (block-size 0)
  (record-iv-length 0)
  (mac-algorithm nil)
  (mac-length 0)
  (key nil)
  (mac-key nil)
  (fixed-iv nil)			;Implicit part of the AEAD nonce; in TLS
					;1.3 the whole per-connection IV
  (cipher-object nil)			;Stream cipher state (RC4)
  ;; TLS 1.3: the traffic secret the key and IV come from, and the hash,
  ;; for KeyUpdate
  (traffic-secret nil)
  (hash nil))

(defun gen-key-material (session)
  "Derive the master secret and keys for the negotiated cipher suite, and
make them the pending read and write states. They take effect when
ChangeCipherSpec is sent (write) or received (read)."
  (with-slots (master-secret pre-master-secret client-random server-random mac-key-length
	       enc-key-length role record-iv-length client-write-mac-key
	       server-write-mac-key client-write-key server-write-key
	       client-write-iv server-write-iv cipher-type encryption-algorithm
	       cipher-mode block-size mac-algorithm prf-algorithm fixed-iv-length
	       pending-read-state pending-write-state)
      session
    (setf master-secret
	  (prf pre-master-secret "master secret"
	       (cat-vectors client-random server-random) 48 prf-algorithm))
    ;; Spec recommends this
    (fill pre-master-secret #x0)
    (setf pre-master-secret nil)
    (let* ((iv-length (if (eql cipher-type :aead) fixed-iv-length record-iv-length))
	   (key-block (prf master-secret "key expansion"
			   (cat-vectors server-random client-random)
			   (* 2 (+ mac-key-length enc-key-length iv-length))
			   prf-algorithm))
	   (key-offset 0))
      (setf client-write-mac-key (subseq key-block key-offset mac-key-length))
      (incf key-offset mac-key-length)
      (setf server-write-mac-key (subseq key-block key-offset (+ key-offset mac-key-length)))
      (incf key-offset mac-key-length)
      (setf client-write-key (subseq key-block key-offset (+ key-offset enc-key-length)))
      (incf key-offset enc-key-length)
      (setf server-write-key (subseq key-block key-offset (+ key-offset enc-key-length)))
      (incf key-offset enc-key-length)
      (when (member cipher-type '(:block :aead))
	(setf client-write-iv
	      (subseq key-block key-offset (+ key-offset iv-length)))
	(incf key-offset iv-length)
	(setf server-write-iv
	      (subseq key-block key-offset (+ key-offset iv-length)))))
    (flet ((make-state (key mac-key iv)
	     (make-cipher-state
	      :encryption-algorithm encryption-algorithm
	      :cipher-mode cipher-mode
	      :cipher-type cipher-type
	      :block-size block-size
	      :record-iv-length record-iv-length
	      :mac-algorithm mac-algorithm
	      :mac-length mac-key-length
	      :key key
	      :mac-key mac-key
	      :fixed-iv (and (eql cipher-type :aead) iv)
	      ;; Stream ciphers such as RC4 keep state across records
	      :cipher-object (when (eql encryption-algorithm :rc4)
			       (ironclad:make-cipher :arcfour :key key
							      :mode :stream)))))
      (let ((client (make-state client-write-key client-write-mac-key client-write-iv))
	    (server (make-state server-write-key server-write-mac-key server-write-iv)))
	(if (eql role :client)
	    (setf pending-write-state client pending-read-state server)
	    (setf pending-write-state server pending-read-state client))))))

;; Elliptic curve Diffie-Hellman (RFC 8422)

(defparameter *named-curves* '(:x25519 :secp256r1 :secp384r1)
  "The named groups cl-tls offers and accepts for ECDHE, in order of
preference")

(defun named-curve-code (curve)
  (ecase curve (:secp256r1 23) (:secp384r1 24) (:x25519 29)))

(defun decode-named-curve (code)
  "The keyword for a NamedCurve code, NIL if unsupported"
  (case code (23 :secp256r1) (24 :secp384r1) (29 :x25519)))

(defun ecdh-point-length (curve)
  "Length of a public value: an X25519 u-coordinate, or an uncompressed
NIST curve point (#x04 || x || y)"
  (ecase curve (:x25519 32) (:secp256r1 65) (:secp384r1 97)))

(defun ecdh-generate-key-pair (curve)
  "Return an ephemeral private key and its encoded public value"
  (multiple-value-bind (private-key public-key)
      (ironclad:generate-key-pair (if (eql curve :x25519) :curve25519 curve))
    (values private-key
	    (getf (ironclad:destructure-public-key public-key) :y))))

(defun ecdh-shared-secret (curve private-key peer-public-value)
  "The premaster secret from our PRIVATE-KEY and the peer's encoded public
value. An invalid public value is an illegal_parameter."
  (flet ((invalid ()
	   (error 'exception
		  :log "Invalid ECDH public value"
		  :alert :illegal-parameter)))
    ;; Ironclad does not check lengths, so do that first
    (unless (= (length peer-public-value) (ecdh-point-length curve))
      (invalid))
    (let ((peer-public-value
	    (coerce peer-public-value '(simple-array (unsigned-byte 8) (*)))))
      (ecase curve
	(:x25519
	 (let ((shared (ironclad:diffie-hellman
			private-key
			(ironclad:make-public-key :curve25519 :y peer-public-value))))
	   ;; A low-order point yields all zeros (RFC 7748 6.1)
	   (when (every #'zerop shared)
	     (invalid))
	   shared))
	((:secp256r1 :secp384r1)
	 ;; Only uncompressed points (RFC 8422 5.1.2). Ironclad checks
	 ;; that the point is on the curve.
	 (unless (= (aref peer-public-value 0) 4)
	   (invalid))
	 (let ((shared (handler-case
			   (ironclad:diffie-hellman
			    private-key
			    (ironclad:make-public-key curve :y peer-public-value))
			 (ironclad:invalid-curve-point () (invalid)))))
	   ;; The premaster secret is the x-coordinate (RFC 8422 5.10)
	   (subseq shared 1 (1+ (floor (length shared) 2)))))))))

;; Signature algorithms (RFC 5246 7.4.1.4.1)

(defparameter *signature-algorithms*
  '((:sha256 :ecdsa) (:sha256 :rsa-pss) (:sha256 :rsa)
    (:sha384 :ecdsa) (:sha384 :rsa-pss) (:sha384 :rsa)
    (:sha512 :ecdsa) (:sha512 :rsa-pss) (:sha512 :rsa)
    (:sha256 :dsa))
  "The (hash signature) pairs cl-tls offers to peers and accepts from them,
in order of preference. SHA-1 and MD5 are excluded (RFC 9155). :rsa-pss is
RSASSA-PSS with an RSA (rsaEncryption) key, the rsa_pss_rsae_* schemes of
RFC 8446, which TLS 1.2 may use too. In TLS 1.3, :ecdsa pairs also fix the
curve (SHA-256 with P-256, SHA-384 with P-384), and :rsa and :dsa are not
used for handshake signatures.")

(defun hash-algorithm-code (hash)
  (ecase hash (:md5 1) (:sha1 2) (:sha224 3) (:sha256 4) (:sha384 5) (:sha512 6)))

(defun signature-algorithm-code (signature)
  (ecase signature (:rsa 1) (:dsa 2) (:ecdsa 3)))

(defun signature-algorithm-octets (algorithm)
  "The two octets of a (hash signature) pair: SignatureAndHashAlgorithm in
TLS 1.2, SignatureScheme in TLS 1.3"
  (destructuring-bind (hash signature) algorithm
    (if (eql signature :rsa-pss)
	;; rsa_pss_rsae_sha256/384/512: 0x0804, 0x0805, 0x0806
	(list 8 (ecase hash (:sha256 4) (:sha384 5) (:sha512 6)))
	(list (hash-algorithm-code hash) (signature-algorithm-code signature)))))

(defun encode-signature-algorithms (algorithms)
  "Encode a list of (hash signature) pairs as SignatureAndHashAlgorithm octets"
  (make-octet-vector :initial-contents
		     (loop for algorithm in algorithms
			   append (signature-algorithm-octets algorithm))))

(defun decode-signature-algorithm (hash-code signature-code)
  "The (hash signature) pair for a SignatureAndHashAlgorithm, NIL if unknown"
  (if (= hash-code 8)
      (case signature-code
	(4 (list :sha256 :rsa-pss))
	(5 (list :sha384 :rsa-pss))
	(6 (list :sha512 :rsa-pss)))
      (let ((hash (case hash-code
		    (1 :md5) (2 :sha1) (3 :sha224) (4 :sha256) (5 :sha384) (6 :sha512)))
	    (signature (case signature-code (1 :rsa) (2 :dsa) (3 :ecdsa))))
	(and hash signature (list hash signature)))))

(defun decode-signature-algorithms (octets)
  "Decode a list of SignatureAndHashAlgorithm values, skipping unknown ones
such as the EdDSA code points peers commonly include"
  (unless (evenp (length octets))
    (error 'exception
	   :log "Odd-length SignatureAndHashAlgorithm list"
	   :alert :decode-error))
  (loop for i from 0 below (length octets) by 2
	for algorithm = (decode-signature-algorithm (aref octets i)
						    (aref octets (1+ i)))
	when algorithm collect algorithm))

(defun choose-signature-algorithm (key-type peer-algorithms)
  "The (hash signature) pair to sign with using a KEY-TYPE (:rsa, :dsa or
:ecdsa) key.
PEER-ALGORITHMS lists the pairs the peer accepts, in its order of
preference, or is :DEFAULT if the peer did not say, in which case RFC 5246
mandates SHA-1."
  (if (eql peer-algorithms :default)
      (list :sha1 key-type)
      (or (find-if (lambda (algorithm)
		     (and (eql (second algorithm) key-type)
			  (member algorithm *signature-algorithms* :test #'equal)))
		   peer-algorithms)
	  (error 'exception
		 :log "No signature algorithm in common with the peer"
		 :alert :handshake-failure))))

;; struct {
;; SignatureAndHashAlgorithm algorithm;
;; opaque signature<0..2^16-1>;
;;       } DigitallySigned;

(defun digitally-sign (session data)
  "Create a digitally-signed struct over DATA"
  (with-slots (role extensions-data authentication-method priv-key
	       supported-sig-algos certificate) session
    (destructuring-bind (hash-algorithm signature-algorithm)
	(if (eql role :server)
	    ;; ServerKeyExchange: the client's signature_algorithms extension
	    (choose-signature-algorithm
	     authentication-method
	     (supported-signature-algorithms extensions-data))
	    ;; CertificateVerify: the server's CertificateRequest
	    (choose-signature-algorithm
	     (first (getf (subject-pki
			   (tbs-certificate (x509-decode (first certificate))))
			  :algorithm-identifier))
	     supported-sig-algos))
      (fast-io:with-fast-output (out)
	(fast-io:fast-write-byte (hash-algorithm-code hash-algorithm) out)
	(fast-io:fast-write-byte (signature-algorithm-code signature-algorithm) out)
	(let ((signature
		(ecase signature-algorithm
		  (:dsa
		   (let* ((digest (ironclad:digest-sequence hash-algorithm data))
			  (raw-signature (ironclad:destructure-signature
					  :dsa
					  (ironclad:sign-message priv-key digest))))
		     (create-asn-sequence
		      (list (getf raw-signature :r) :integer)
		      (list (getf raw-signature :s) :integer))))
		  (:rsa
		   (rsassa-pkcs1.5-sign priv-key data hash-algorithm))
		  (:ecdsa
		   (ecdsa-sign priv-key (ironclad:digest-sequence hash-algorithm data))))))
	  (fast-io:writeu16-be (length signature) out)
	  (fast-io:fast-write-sequence signature out))))))

(defun verify-signed-data (session data algorithm signature)
  "Verify a digitally-signed struct. Only the signature algorithms we offered
(*signature-algorithms*) are accepted."
  (with-slots (pub-key) session
    (flet ((fail () (return-from verify-signed-data nil)))
      (destructuring-bind (&optional hash-alg signature-alg)
	  (decode-signature-algorithm (aref algorithm 0) (aref algorithm 1))
	(unless (and (member (list hash-alg signature-alg) *signature-algorithms*
			     :test #'equal)
		     (if (eql signature-alg :ecdsa)
			 (ecdsa-key-curve pub-key)
			 (typep pub-key (ecase signature-alg
					  ((:rsa :rsa-pss) 'ironclad:rsa-public-key)
					  (:dsa 'ironclad:dsa-public-key)))))
	  (fail))
	(ecase signature-alg
	  (:dsa
	   (let ((digest (ironclad:digest-sequence hash-alg data)))
	     (multiple-value-bind (type contents) (parse-der signature)
	       (unless (and (eql type :sequence)
			    (= (length contents) 2)
			    (every (lambda (arg)
				     (asn-type-matches-p :integer arg))
				   contents))
		 (fail))
	       (destructuring-bind (r s) contents
		 (ironclad:verify-signature
		  pub-key digest
		  (ironclad:make-signature :dsa :r (second r) :s (second s)
						:n-bits (integer-length
							 (getf (ironclad:destructure-public-key pub-key)
							       :q))))))))
	  (:rsa
	   (rsassa-pkcs1.5-verify pub-key data signature hash-alg))
	  (:rsa-pss
	   (rsassa-pss-verify pub-key data signature hash-alg))
	  (:ecdsa
	   (ecdsa-verify pub-key (ironclad:digest-sequence hash-alg data) signature)))))))

(defun sign-dh-params (session params)
  (with-slots (client-random server-random) session
    (let ((data (cat-vectors client-random server-random params)))
      (digitally-sign session data))))

(defun verify-signed-params (session dh-params algorithm signature)
  (with-slots (client-random server-random) session
    (let ((data (cat-vectors client-random server-random dh-params)))
      (verify-signed-data session data algorithm signature))))
