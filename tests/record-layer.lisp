;;; The record layer: protection, fragmentation, and rejection of every
;;; corrupted record with bad_record_mac
(in-package :cl-tls/tests)

(def-suite :record-layer :in :cl-tls)
(in-suite :record-layer)

(defparameter *record-ciphers*
  ;; name encryption mode type block-size record-iv-length mac mac-length key-length
  '(("AES128-SHA256" :aes :cbc :block 16 16 :sha256 32 16)
    ("AES256-SHA" :aes :cbc :block 16 16 :sha1 20 32)
    ("3DES-SHA" :3des :cbc :block 8 8 :sha1 20 24)
    ("RC4-SHA" :rc4 nil :stream 0 0 :sha1 20 16)
    ("NULL-SHA256" :null nil :stream 0 0 :sha256 32 0)
    ("AES128-GCM" :aes :gcm :aead 0 8 nil 0 16)
    ("AES256-GCM" :aes :gcm :aead 0 8 nil 0 32)))

(defun random-keys (spec)
  "Key material for one direction: (key mac-key fixed-iv)"
  (destructuring-bind (name enc mode type block iv mac mac-length key-length) spec
    (declare (ignore name enc mode block iv mac))
    (list (random-octets (max 1 key-length))
	  (random-octets mac-length)
	  (and (eql type :aead) (random-octets 4)))))

(defun make-state (spec keys)
  "A fresh cipher state (the RC4 state must not be shared between the
writing and reading sides)"
  (destructuring-bind (name enc mode type block iv mac mac-length key-length) spec
    (declare (ignore name key-length))
    (destructuring-bind (key mac-key fixed-iv) keys
      (tls::make-cipher-state
       :encryption-algorithm enc :cipher-mode mode :cipher-type type
       :block-size block :record-iv-length iv :mac-algorithm mac
       :mac-length mac-length :key key :mac-key mac-key :fixed-iv fixed-iv
       :cipher-object (when (eql enc :rc4)
			(ironclad:make-cipher :arcfour :key key :mode :stream))))))

(defun write-records (spec keys &rest messages)
  "The octets cl-tls sends for application data MESSAGES"
  (let* ((stream (make-instance 'fast-io:fast-output-stream))
	 (session (make-instance 'tls::client-session :output-stream stream)))
    (setf (slot-value session 'tls::write-state) (make-state spec keys)
	  (slot-value session 'tls::session-write-state) :encrypted)
    (dolist (message messages)
      (tls::send session tls::+application-data+ message))
    (fast-io:finish-output-stream stream)))

(defun read-records (spec keys data)
  "The contents of the records in DATA, or the alert raised. Anything other
than an alert or a clean end of data is returned as (:CRASH ...)."
  (let ((session (make-instance 'tls::client-session
				:input-stream (make-instance 'fast-io:fast-input-stream :vector data)))
	(contents nil))
    (setf (slot-value session 'tls::read-state) (make-state spec keys)
	  (slot-value session 'tls::session-read-state) :encrypted
	  (slot-value session 'tls::state) :open)
    (handler-case
	(loop (push (nth-value 1 (tls::get-record session)) contents))
      ;; End of the data
      (tls:tls-stream-error () (nreverse contents))
      (tls::exception (e) (tls::alert e))
      (error (e) (list :crash (type-of e) (princ-to-string e))))))

(defun record (content-type body)
  "A record with BODY as its fragment"
  (octets content-type 3 3 (tls::integer-to-octets (length body) 2) body))

(defun tally (results)
  "Count each distinct result: an alist of (result . count)"
  (let ((counts nil))
    (dolist (result results counts)
      (let ((entry (assoc result counts :test #'equal)))
	(if entry (incf (cdr entry)) (push (cons result 1) counts))))))

(test round-trips
  "Messages of every size come back intact, including those spanning
several records"
  (dolist (spec *record-ciphers*)
    (let ((keys (random-keys spec)))
      (dolist (length '(1 15 16 17 100 16384 16385 40000))
	(let* ((message (random-octets length))
	       (result (read-records spec keys (write-records spec keys message))))
	  (is (and (listp result)
		   (= (length result) (ceiling length 16384))
		   (equalp message (apply #'octets result)))
	      "~A: ~D-octet message did not round-trip: ~S"
	      (first spec) length (if (listp result) (length result) result)))))))

(test bit-flips
  "Flipping any single bit of a record's body yields bad_record_mac"
  (dolist (spec *record-ciphers*)
    (let* ((keys (random-keys spec))
	   (good (write-records spec keys (random-octets 100)))
	   (results
	     (loop for i from 5 below (length good)
		   nconc (loop for bit below 8
			       collect (let ((bad (copy-seq good)))
					 (setf (aref bad i) (logxor (aref bad i) (ash 1 bit)))
					 (read-records spec keys bad))))))
      (is (equal (list (cons :bad-record-mac (* 8 (- (length good) 5))))
		 (tally results))
	  "~A: ~S" (first spec) (tally results)))))

(test random-records
  "Random record bodies of every length from 0 to 300 yield bad_record_mac"
  (dolist (spec *record-ciphers*)
    (let* ((keys (random-keys spec))
	   (results (loop for length from 0 to 300
			  nconc (loop repeat 3
				      collect (read-records
					       spec keys
					       (record tls::+application-data+
						       (random-octets length)))))))
      (is (equal (list (cons :bad-record-mac (* 3 301))) (tally results))
	  "~A: ~S" (first spec) (tally results)))))

(test cbc-padding
  "A CBC record with a valid MAC is accepted with correct padding and
rejected with bad_record_mac if any padding octet is wrong"
  (dolist (spec (subseq *record-ciphers* 0 3))
    (destructuring-bind (name enc mode type block iv mac mac-length key-length) spec
      (declare (ignore enc mode type mac key-length))
      (let* ((keys (random-keys spec))
	     (content (random-octets 10))
	     ;; Enough padding to fill the last block, plus a whole block
	     ;; so that there are several padding octets to corrupt
	     (pad (+ block (- block 1 (mod (+ 10 mac-length) block)))))
	(flet ((record-with-padding (padding)
		 (let* ((state (make-state spec keys))
			(mac (tls::record-mac state 0 #(3 3) tls::+application-data+ content))
			;; ... padding, then padding_length
			(body (octets (random-octets iv) content mac padding pad))
			(session (make-instance 'tls::client-session)))
		   (setf (slot-value session 'tls::write-state) state)
		   (tls::encrypt session body)
		   (record tls::+application-data+ body))))
	  (let ((good (make-array pad :element-type '(unsigned-byte 8) :initial-element pad)))
	    (is (equalp (list content)
			(read-records spec keys (record-with-padding good)))
		"~A: correct padding rejected" name)
	    (dotimes (i pad)
	      (let ((bad (copy-seq good)))
		(setf (aref bad i) (logxor pad 1))
		(is (eql :bad-record-mac
			 (read-records spec keys (record-with-padding bad)))
		    "~A: wrong padding octet ~D accepted" name i)))))))))
