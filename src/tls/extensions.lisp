;; https://tools.ietf.org/html/rfc5246#section-7.4.1.4
;; https://tools.ietf.org/html/rfc6066
(in-package :cl-tls)

(defgeneric parse-extension (session extension-data type))

(defconstant +renegotiation-info+ #xff01)

(defun parse-hello-extensions (data)
  "Split the extensions block of a hello message into a list of
(extension-type . extension-data). Signals a decode_error exception if the
block is malformed or contains more than one extension of the same type."
  (flet ((fail (why)
	   (error 'exception
		  :log (format nil "Malformed hello extensions: ~A" why)
		  :alert :decode-error)))
    (let ((len (length data))
	  (pos 0)
	  (extensions nil))
      (loop
	while (< pos len)
	do (when (> (+ pos 4) len)
	     (fail "truncated extension header"))
	   (let* ((type (octets-to-integer data :start pos :end (+ pos 2)))
		  (end (+ pos 4 (octets-to-integer data :start (+ pos 2)
							:end (+ pos 4)))))
	     (when (> end len)
	       (fail "extension data overruns the extensions block"))
	     (when (assoc type extensions)
	       (fail (format nil "duplicate extension type ~D" type)))
	     (push (cons type (subseq data (+ pos 4) end)) extensions)
	     (setf pos end)))
      (nreverse extensions))))

(defun create-renegotiation-info (renegotiated-connection)
  "A renegotiation_info extension (RFC 5746) carrying RENEGOTIATED-CONNECTION,
an octet vector that is empty for an initial handshake"
  (pack-extension :renegotiation-info
		  (cat-vectors (make-octet-vector
				:initial-contents
				(list (length renegotiated-connection)))
			       renegotiated-connection)))

(defun renegotiation-info-matches-p (extension-data renegotiated-connection)
  "True if EXTENSION-DATA is a renegotiation_info body carrying exactly
RENEGOTIATED-CONNECTION"
  (and (= (length extension-data) (1+ (length renegotiated-connection)))
       (= (aref extension-data 0) (length renegotiated-connection))
       (equalp (subseq extension-data 1) renegotiated-connection)))

(defmethod parse-extension (session extension-data (type (eql :server-name)))
  (with-slots (extensions-data) session
    (fast-io:with-fast-input (server-name-list extension-data)
      (handler-case
	  (loop
	    for sn-length = (fast-io:readu16-be server-name-list)
	    for sn = (fast-io:make-octet-vector sn-length)
	    while (< (fast-io:buffer-position server-name-list) (length extensions-data))
	    do
	       (fast-io:fast-read-sequence sn server-name-list)
	       (case (aref sn 0)
		 (0 (push
		     (handler-case
			 (babel:octets-to-string sn :encoding :ascii)
		       (babel:character-decoding-error nil
			 (error 'exception
				:log "SNI hostname is not ASCII"
				:alert :decode-error)))
		     (host-name extensions-data)))
		 (otherwise
		  (error 'exception
			 :log "Unknown SNI name_type"
			 :alert :illegal-parameter))))
	(end-of-file nil
	  (error 'exception
		 :log "Invalid encoding of SNI extension"
		 :alert :decode-error))))))

(defmethod parse-extension (session extension-data (type (eql :max-fragment-length)))
  (cond ((plusp (length extension-data))
	 (with-slots (extensions-data) session
	   (setf (max-fragment-length extensions-data)
		 (case (aref extension-data 0)
		   (1 (expt 2 9))
		   (2 (expt 2 10))
		   (3 (expt 2 11))
		   (4 (expt 2 12))
		   (otherwise
		    (error 'exception
			   :log "Illegal/Unsupported MaxFragmentLength"
			   :alert :illegal-parameter))))))
	(t
	 (error 'exception
		:log "Bad MaxFragmentLength extension-data"
		:alert :decode-error))))

(defmethod parse-extension (session extension-data (type (eql :client-certificate-url)))
  (with-slots (extensions-data) session
    (setf (client-certificate-url extensions-data) t)))

(defun parse-signature-algorithms-extension (extension-data)
  "Decode a signature_algorithms extension into (hash signature) pairs"
  (unless (and (>= (length extension-data) 2)
	       (= (octets-to-integer extension-data :start 0 :end 2)
		  (- (length extension-data) 2)))
    (error 'exception
	   :log "Bad signature_algorithms extension"
	   :alert :decode-error))
  (decode-signature-algorithms (subseq extension-data 2)))

(defun create-supported-groups ()
  "A supported_groups extension listing *named-curves*"
  (let ((groups (make-octet-vector :length (* 2 (length *named-curves*)))))
    (loop for curve in *named-curves*
	  for i from 0 by 2
	  do (replace groups (integer-to-octets (named-curve-code curve) 2) :start1 i))
    (pack-extension :supported-groups
		    (cat-vectors (integer-to-octets (length groups) 2) groups))))

(defun create-ec-point-formats ()
  "An ec_point_formats extension: uncompressed points only"
  (pack-extension :ec-point-formats (make-octet-vector :initial-contents '(1 0))))

(defun parse-supported-groups-extension (extension-data)
  "The named curves we support from a supported_groups extension, in the
peer's order"
  (unless (and (>= (length extension-data) 2)
	       (= (octets-to-integer extension-data :start 0 :end 2)
		  (- (length extension-data) 2))
	       (evenp (length extension-data)))
    (error 'exception
	   :log "Bad supported_groups extension"
	   :alert :decode-error))
  (loop for i from 2 below (length extension-data) by 2
	for curve = (decode-named-curve
		     (octets-to-integer extension-data :start i :end (+ i 2)))
	when (and curve (member curve *named-curves*)) collect curve))

(defun create-signature-algorithms ()
  "A signature_algorithms extension listing *signature-algorithms*"
  (let ((algorithms (encode-signature-algorithms *signature-algorithms*)))
    (pack-extension :signature-algorithms
		    (cat-vectors (integer-to-octets (length algorithms) 2)
				 algorithms))))

(defmethod parse-extension (session extension-data (type (eql :trusted-ca-keys)))
  ;; TODO
  )

(defmethod parse-extension (session extension-data (type (eql :truncated-hmac)))
  ;; TODO
  )

(defmethod parse-extension (session extension-data (type (eql :status-request)))
  
  )

(defun pack-extension (extension-type extension-data)
  (let* ((ext-len (length extension-data))
	 (ext (fast-io:make-octet-vector (+ 2 2 ext-len))))
    (replace ext
	     (integer-to-octets (case extension-type
				  (:signature-algorithms 13) (:server-name 0)
				  (:max-fragment-length 1) (:trusted-ca-keys 3)
				  (:truncated-hmac 4) (:status-request 5)
				  (:renegotiation-info +renegotiation-info+)
				  (:supported-groups 10) (:ec-point-formats 11)
				  (otherwise (error "Unsupported extension type")))
				2))
    (replace ext (integer-to-octets ext-len 2) :start1 2)
    (replace ext extension-data :start1 4)
    ext))

(defun create-cert-status-request ()
  ;; TODO
  )

(defun create-sni (fqdn)
  (let* ((fqdn-octets (babel:string-to-octets fqdn :encoding :ascii))
	 (hostname-len (length fqdn-octets))
	 (server-name-list
	   (fast-io:make-octet-vector (+ 2 1 2 hostname-len))))
    (replace server-name-list
	     (integer-to-octets (+ 1 2 hostname-len) 2))
    (setf (aref server-name-list 2) 0)
    (replace server-name-list (integer-to-octets hostname-len 2)
	     :start1 3)
    (replace server-name-list fqdn-octets :start1 5)
    (pack-extension :server-name server-name-list)))
