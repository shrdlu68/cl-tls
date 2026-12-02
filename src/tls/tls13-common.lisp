;; TLS 1.3 (RFC 8446): constants, cipher suites, the key schedule and hello
;; extensions. The handshake itself is in tls13.lisp.
(in-package :cl-tls)

(defconstant +new-session-ticket+ 4)
(defconstant +encrypted-extensions+ 8)
(defconstant +key-update+ 24)
(defconstant +message-hash+ 254)

;; Extension types (RFC 8446 4.2)
(defconstant +extension-server-name+ 0)
(defconstant +extension-supported-groups+ 10)
(defconstant +extension-signature-algorithms+ 13)
(defconstant +extension-pre-shared-key+ 41)
(defconstant +extension-early-data+ 42)
(defconstant +extension-supported-versions+ 43)
(defconstant +extension-cookie+ 44)
(defconstant +extension-psk-key-exchange-modes+ 45)
(defconstant +extension-key-share+ 51)

(defparameter +hello-retry-request-random+
  (ironclad:hex-string-to-byte-array
   "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
  "The ServerHello.random of a HelloRetryRequest: SHA-256 of
\"HelloRetryRequest\" (RFC 8446 4.1.3)")

(defparameter +tls12-downgrade-sentinel+
  (make-octet-vector :initial-contents #(#x44 #x4F #x57 #x4E #x47 #x52 #x44 #x01))
  "\"DOWNGRD\" 01: the end of the random of a TLS 1.2 ServerHello from a
server that supports TLS 1.3 (RFC 8446 4.1.3)")

(defparameter +tls11-downgrade-sentinel+
  (make-octet-vector :initial-contents #(#x44 #x4F #x57 #x4E #x47 #x52 #x44 #x00)))

(defun tls13-downgrade-sentinel-p (server-random)
  (let ((end (subseq server-random 24)))
    (or (equalp end +tls12-downgrade-sentinel+)
	(equalp end +tls11-downgrade-sentinel+))))

;;; Cipher suites

(defparameter *tls13-cipher-suites*
  '(((#x13 #x01) :aes 16 :sha256)		;TLS_AES_128_GCM_SHA256
    ((#x13 #x02) :aes 32 :sha384))		;TLS_AES_256_GCM_SHA384
  "TLS 1.3 cipher suites offered, in order of preference: (code cipher
key-length hash)")

(defun tls13-cipher-suite-octets ()
  (make-octet-vector :initial-contents
		     (loop for (code) in *tls13-cipher-suites* append code)))

(defun tls13-cipher-suite (octets)
  "The *TLS13-CIPHER-SUITES* entry for the two octets of a suite, or NIL"
  (find-if (lambda (suite) (equalp (coerce (first suite) 'vector) octets))
	   *tls13-cipher-suites*))

(defun tls13-cipher-suite-p (octets)
  "True for a TLS 1.3 cipher suite code (13,xx), supported or not"
  (= (aref octets 0) #x13))

;;; HKDF (RFC 5869) and the key schedule (RFC 8446 7.1)

(defun hmac (hash key data)
  (let ((hmac (ironclad:make-hmac (coerce key '(simple-array (unsigned-byte 8) (*))) hash)))
    (ironclad:update-hmac hmac (coerce data '(simple-array (unsigned-byte 8) (*))))
    (ironclad:hmac-digest hmac)))

(defun hkdf-extract (hash salt ikm)
  "HKDF-Extract. An empty SALT stands for HashLen zero octets."
  (hmac hash
	(if (zerop (length salt))
	    (make-octet-vector :length (ironclad:digest-length hash))
	    salt)
	ikm))

(defun hkdf-expand (hash prk info length)
  (let ((hash-length (ironclad:digest-length hash)))
    (assert (<= length (* 255 hash-length)))
    (let ((out (make-octet-vector :length length))
	  (block (make-octet-vector :length 0)))
      (loop for i from 1
	    for start from 0 by hash-length
	    while (< start length)
	    do (setf block (hmac hash prk (cat-vectors block info
						       (make-octet-vector :initial-contents (list i)))))
	       (replace out block :start1 start))
      out)))

(defun hkdf-expand-label (hash secret label context length)
  "HKDF-Expand-Label(Secret, Label, Context, Length)"
  (let ((label (ironclad:ascii-string-to-byte-array (concatenate 'string "tls13 " label))))
    (hkdf-expand hash secret
		 (cat-vectors (integer-to-octets length 2)
			      (make-octet-vector :initial-contents (list (length label)))
			      label
			      (make-octet-vector :initial-contents (list (length context)))
			      context)
		 length)))

(defun derive-secret (hash secret label transcript-hash)
  "Derive-Secret, given the hash of the transcript rather than the messages"
  (hkdf-expand-label hash secret label transcript-hash (ironclad:digest-length hash)))

(defun empty-hash (hash)
  (ironclad:digest-sequence hash (make-octet-vector :length 0)))

(defun tls13-handshake-secrets (hash shared-secret transcript-hash)
  "From the (EC)DHE shared secret and the hash of ClientHello...ServerHello:
the handshake secret and the client and server handshake traffic secrets.
There is no PSK, so the early secret uses zeros."
  (let* ((zeros (make-octet-vector :length (ironclad:digest-length hash)))
	 (early-secret (hkdf-extract hash (make-octet-vector :length 0) zeros))
	 (handshake-secret (hkdf-extract hash
					 (derive-secret hash early-secret "derived"
							(empty-hash hash))
					 shared-secret)))
    (values handshake-secret
	    (derive-secret hash handshake-secret "c hs traffic" transcript-hash)
	    (derive-secret hash handshake-secret "s hs traffic" transcript-hash))))

(defun tls13-application-secrets (hash handshake-secret transcript-hash)
  "From the handshake secret and the hash of ClientHello...server Finished:
the master secret and the client and server application traffic secrets"
  (let ((master-secret (hkdf-extract hash
				     (derive-secret hash handshake-secret "derived"
						    (empty-hash hash))
				     (make-octet-vector :length (ironclad:digest-length hash)))))
    (values master-secret
	    (derive-secret hash master-secret "c ap traffic" transcript-hash)
	    (derive-secret hash master-secret "s ap traffic" transcript-hash))))

(defun tls13-traffic-key-and-iv (hash secret key-length)
  (values (hkdf-expand-label hash secret "key" (make-octet-vector :length 0) key-length)
	  (hkdf-expand-label hash secret "iv" (make-octet-vector :length 0) 12)))

(defun tls13-next-traffic-secret (hash secret)
  "The traffic secret after a KeyUpdate (RFC 8446 7.2)"
  (hkdf-expand-label hash secret "traffic upd" (make-octet-vector :length 0)
		     (ironclad:digest-length hash)))

(defun tls13-finished-verify-data (hash base-key transcript-hash)
  "Finished.verify_data from a handshake traffic secret (RFC 8446 4.4.4)"
  (hmac hash
	(hkdf-expand-label hash base-key "finished" (make-octet-vector :length 0)
			   (ironclad:digest-length hash))
	transcript-hash))

(defun message-hash-message (hash client-hello)
  "The synthetic message_hash handshake message that replaces the first
ClientHello in the transcript after a HelloRetryRequest (RFC 8446 4.4.1)"
  (let ((digest (ironclad:digest-sequence hash client-hello)))
    (cat-vectors (make-octet-vector :initial-contents (list +message-hash+ 0 0 (length digest)))
		 digest)))

;;; Hello extensions

(defun extension (type data)
  "An extension: type, then DATA with its 16-bit length"
  (cat-vectors (integer-to-octets type 2) (integer-to-octets (length data) 2) data))

(defun vector-8 (data)
  "DATA preceded by its 8-bit length"
  (cat-vectors (make-octet-vector :initial-contents (list (length data))) data))

(defun vector-16 (data)
  (cat-vectors (integer-to-octets (length data) 2) data))

(defun vector-24 (data)
  (cat-vectors (integer-to-octets (length data) 3) data))

(defun create-tls13-client-hello-extensions (session)
  "supported_versions, key_share, psk_key_exchange_modes and, after a
HelloRetryRequest, cookie. The key share is for our preferred group, or the
one a HelloRetryRequest asked for."
  (with-slots (key-shares hello-retry-request named-curve cookie) session
    (let ((curve (if hello-retry-request named-curve (first *named-curves*))))
      (multiple-value-bind (private-key public-value) (ecdh-generate-key-pair curve)
	(setf key-shares (list (cons curve private-key)))
	(cat-vectors
	 (extension +extension-supported-versions+
		    (vector-8 (if (tls12-enabled-p)
				  (make-octet-vector :initial-contents '(3 4 3 3))
				  (make-octet-vector :initial-contents '(3 4)))))
	 (extension +extension-key-share+
		    (vector-16 (cat-vectors (integer-to-octets (named-curve-code curve) 2)
					    (vector-16 public-value))))
	 ;; psk_dhe_ke, so that servers send (ignored) session tickets as
	 ;; they would to any client
	 (extension +extension-psk-key-exchange-modes+
		    (make-octet-vector :initial-contents '(1 1)))
	 (if cookie
	     (extension +extension-cookie+ (vector-16 cookie))
	     (make-octet-vector :length 0)))))))

(defun tls13-selected-version (extensions)
  "The version a ServerHello's supported_versions extension selects, or NIL"
  (let ((selected (assoc +extension-supported-versions+
			 (parse-hello-extensions extensions))))
    (when selected
      (unless (= (length (cdr selected)) 2)
	(error 'exception
	       :log "Malformed supported_versions extension"
	       :alert :decode-error))
      (octets-to-integer (cdr selected)))))

(defun client-supported-versions (extensions)
  "The versions in a ClientHello's supported_versions extension (an alist
of parsed extensions), as integers"
  (let ((versions (cdr (assoc +extension-supported-versions+ extensions))))
    (when versions
      (unless (and (plusp (length versions))
		   (= (aref versions 0) (1- (length versions)))
		   (evenp (aref versions 0)))
	(error 'exception
	       :log "Malformed supported_versions extension"
	       :alert :decode-error))
      (loop for i from 1 below (length versions) by 2
	    collect (octets-to-integer versions :start i :end (+ i 2))))))

(defun tls13-offered-p (extensions)
  (member #x0304 (client-supported-versions extensions)))
