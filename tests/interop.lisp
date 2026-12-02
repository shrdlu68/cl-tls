;;; Interoperability with OpenSSL: cl-tls runs in this process, against
;;; openssl s_server and s_client subprocesses on localhost. Skipped if the
;;; openssl command is not available.
(in-package :cl-tls/tests)

(def-suite :interop :in :cl-tls
  :description "TLS 1.2 against OpenSSL, at its default security settings")
(in-suite :interop)

(defparameter *timeout* 20
  "Seconds to wait for OpenSSL to produce expected output")

(defparameter *message-size* 40000
  "Octets sent each way, enough for three records")

(defun openssl-available-p ()
  (ignore-errors
   (zerop (nth-value 2 (uiop:run-program '("openssl" "version")
					 :ignore-error-status t)))))


(defparameter *openssl-version* "-tls1_2"
  "The OpenSSL option that fixes the protocol version: -tls1_2 or -tls1_3")

(defun cipher-option ()
  "OpenSSL's option restricting the cipher suites of the current version"
  (if (equal *openssl-version* "-tls1_3") "-ciphersuites" "-cipher"))

(defparameter *server-certificate* "server"
  "Fixture name of the certificate and key the server uses, cl-tls or
OpenSSL")

(defun next-port ()
  "A free localhost port, chosen by the operating system"
  (let ((socket (usocket:socket-listen "127.0.0.1" 0)))
    (prog1 (usocket:get-local-port socket)
      (usocket:socket-close socket))))

;;; OpenSSL subprocesses

(defstruct (openssl (:constructor %make-openssl))
  process
  (output (make-array 0 :element-type 'character :adjustable t :fill-pointer 0))
  (lock (bt:make-lock "openssl output")))

(defun start-openssl (&rest arguments)
  "Run openssl with ARGUMENTS (flattened, NILs dropped), collecting its
output in a background thread"
  (let* ((process (uiop:launch-program
		   (cons "openssl" (mapcar #'princ-to-string (alexandria:flatten arguments)))
		   :input :stream :output :stream :error-output :output))
	 (openssl (%make-openssl :process process)))
    (bt:make-thread
     (lambda ()
       (ignore-errors
	(loop for char = (read-char (uiop:process-info-output process) nil)
	      while char
	      do (bt:with-lock-held ((openssl-lock openssl))
		   (vector-push-extend char (openssl-output openssl))))))
     :name "openssl output")
    openssl))

(defun openssl-output-so-far (openssl)
  (bt:with-lock-held ((openssl-lock openssl))
    (copy-seq (openssl-output openssl))))

(defun wait-for (openssl predicate)
  "Wait until PREDICATE is true of OPENSSL's output; true if it became so
within *TIMEOUT* seconds"
  (loop with deadline = (+ (get-internal-real-time)
			   (* *timeout* internal-time-units-per-second))
	when (funcall predicate (openssl-output-so-far openssl))
	  return t
	when (> (get-internal-real-time) deadline)
	  return nil
	do (sleep 0.05)))

(defun containing (string)
  (lambda (output) (search string output)))

(defun occurring (string n)
  "True of output containing STRING at least N times"
  (lambda (output)
    (>= (loop with start = 0
	      for position = (search string output :start2 start)
	      while position
	      count t
	      do (setf start (1+ position)))
	n)))

(defun with-count (char n)
  (lambda (output) (>= (count char output) n)))

(defun send-line (openssl line)
  (let ((input (uiop:process-info-input (openssl-process openssl))))
    (write-line line input)
    (finish-output input)))

(defun stop-openssl (openssl)
  (let ((process (openssl-process openssl)))
    (ignore-errors (close (uiop:process-info-input process)))
    (when (uiop:process-alive-p process)
      (uiop:terminate-process process))
    (uiop:wait-process process)))

(defmacro with-openssl ((var &rest arguments) &body body)
  `(let ((,var (start-openssl ,@arguments)))
     (unwind-protect (progn ,@body)
       (stop-openssl ,var))))

(defparameter *settings*
  '(tls::*debug-stream* tls:*tls-versions* tls:*signature-algorithms* tls:*named-curves*
    tls:*revocation-checking* tls:*allow-legacy-server-connect* tls:*min-dh-prime-bits*)
  "cl-tls settings a test may bind, passed on to the threads it starts")

(defun in-background (function)
  "Call FUNCTION in a new thread. Returns a function that waits up to
*TIMEOUT* seconds for its value, then returns it, or the error it
signalled, or :TIMEOUT. Keeps a stuck peer from hanging the tests."
  (let* ((settings (mapcar #'symbol-value *settings*))
	 (done nil)
	 (result nil)
	 (thread (bt:make-thread
		  (lambda ()
		    (progv *settings* settings
		      (setf result (handler-case (multiple-value-list (funcall function))
				     (error (e) (list e)))
			    done t)))
		  :name "cl-tls test")))
    (lambda ()
      (loop with deadline = (+ (get-internal-real-time)
			       (* *timeout* internal-time-units-per-second))
	    until (or done (> (get-internal-real-time) deadline))
	    do (sleep 0.02))
      (cond (done (values-list result))
	    (t (ignore-errors (bt:destroy-thread thread))
	       :timeout)))))

(defun with-timeout (function)
  (funcall (in-background function)))

(defmacro def-interop-test (name &body body)
  `(test ,name
     (if (openssl-available-p)
	 (let ((tls::*debug-stream* (make-broadcast-stream)))
	   ,@body)
	 (skip "openssl not found"))))

;;; cl-tls as the client

(defun connect (port &key certificate private-key)
  "Request a tunnel to localhost:PORT. Returns the reader, writer and closer
(all NIL if the handshake failed or timed out) and the socket."
  (let* ((socket (usocket:socket-connect "127.0.0.1" port
					 :element-type '(unsigned-byte 8)))
	 (tunnel (multiple-value-list
		  (with-timeout
		      (lambda ()
			(tls:request-tunnel :io-stream (usocket:socket-stream socket)
					    :peer-dns-name "localhost"
					    :ca-certificates (fixture "root.pem")
					    :certificate certificate
					    :private-key private-key))))))
    (destructuring-bind (&optional reader writer closer) tunnel
      (if (functionp reader)
	  (values reader writer closer socket)
	  (values nil nil nil socket)))))

(defun s-server-arguments (port &rest more)
  (list "s_server" "-accept" port *openssl-version* "-naccept" 1
	"-cert" (fixture (format nil "~A.pem" *server-certificate*))
	"-key" (fixture (format nil "~A.key" *server-certificate*))
	more))

(defun read-string (reader)
  "The next record READER returns, as a string without its final newline;
NIL at the end of the tunnel, :TIMEOUT if nothing arrives in time"
  (with-timeout
      (lambda ()
	(let ((data (funcall reader)))
	  (and data (string-right-trim '(#\Newline) (babel:octets-to-string data)))))))

(defun client-exchange (&key cipher groups)
  "cl-tls client against s_server, restricted to CIPHER and GROUPS if given:
send *MESSAGE-SIZE* octets, then receive a line"
  (let ((port (next-port)))
    (with-openssl (server (s-server-arguments port
					      (and cipher (list (cipher-option) cipher))
					      (and groups (list "-groups" groups))))
      (when (is-true (wait-for server (containing "ACCEPT")) "s_server did not start")
	(multiple-value-bind (reader writer closer socket) (connect port)
	  (unwind-protect
	       (when (is-true reader "~A ~@[~A ~]: handshake failed" cipher groups)
		 (funcall writer (make-array *message-size* :element-type '(unsigned-byte 8)
							    :initial-element (char-code #\x)))
		 (is-true (wait-for server (with-count #\x *message-size*))
			  "~A: s_server did not receive the data" cipher)
		 (when cipher
		   (is-true (wait-for server (containing (format nil "CIPHER is ~A" cipher)))))
		 (send-line server "pong")
		 (is (equal "pong" (read-string reader)))
		 (funcall closer))
	    (usocket:socket-close socket)))))))

;;; cl-tls as the server

(defun initialize-test-listener (&rest options)
  "Initialize the cl-tls listener with *SERVER-CERTIFICATE*. OPTIONS take
precedence over the defaults here."
  (apply #'tls:initialize-listener
	 (append options
		 (list :certificate (fixture (format nil "~A.pem" *server-certificate*))
		       :private-key (fixture (format nil "~A.key" *server-certificate*))
		       :dh-params (fixture "ffdhe2048.pem")
		       :force-reinitialize t))))

(defun start-echo-server (port)
  "Accept one connection on PORT in a new thread and echo every record back,
prefixed with \"echo:\". Returns a function that waits for the thread and
returns :CLOSED, or the condition that ended the connection."
  (let ((listener (usocket:socket-listen "127.0.0.1" port :reuse-address t
							  :element-type '(unsigned-byte 8))))
    (in-background
     (lambda ()
       (unwind-protect
	    (handler-case
		(let ((socket (usocket:socket-accept listener)))
		  (unwind-protect
		       (multiple-value-bind (reader writer)
			   (tls:accept-tunnel :io-stream (usocket:socket-stream socket))
			 (loop for data = (funcall reader)
			       while data
			       do (funcall writer (octets (babel:string-to-octets "echo:")
							  data)))
			 :closed)
		    (usocket:socket-close socket)))
	      ;; s_client exits without close_notify
	      (tls:tls-stream-error () :closed))
	 (usocket:socket-close listener))))))

(defun s-client-arguments (port &rest more)
  (list "s_client" "-connect" (format nil "127.0.0.1:~D" port) *openssl-version*
	"-CAfile" (fixture "root.pem") "-verify_return_error" more))

(defun server-exchange (&key cipher groups expected-key listener-options)
  "s_client against the cl-tls server, restricted to CIPHER and GROUPS if
given: *MESSAGE-SIZE* octets echoed back"
  (apply #'initialize-test-listener listener-options)
  (let* ((port (next-port))
	 (server (start-echo-server port)))
    (with-openssl (client (s-client-arguments port
					      (and cipher (list (cipher-option) cipher))
					      (and groups (list "-groups" groups))))
      (when (is-true (wait-for client (containing "Verify return code: 0 (ok)"))
		     "~A ~@[~A ~]: handshake failed: ~A"
		     cipher groups (openssl-output-so-far client))
	(when cipher
	  (is-true (wait-for client (containing (format nil "Cipher is ~A" cipher)))
		   "~A not negotiated: ~A" cipher (openssl-output-so-far client)))
	(when expected-key
	  (is-true (wait-for client (containing (format nil "Peer Temp Key: ~A" expected-key)))
		   "Expected key exchange ~A" expected-key))
	(send-line client (make-string *message-size* :initial-element #\y))
	(is-true (wait-for client (with-count #\y *message-size*))
		 "~A: data not echoed back" cipher)))
    (is (eql :closed (funcall server)))))

;;; Tests

(defparameter *rsa-suites*
  '("ECDHE-RSA-AES128-GCM-SHA256" "ECDHE-RSA-AES256-GCM-SHA384"
    "DHE-RSA-AES128-GCM-SHA256" "DHE-RSA-AES256-GCM-SHA384"
    "ECDHE-RSA-AES128-SHA256" "ECDHE-RSA-AES256-SHA384"
    "ECDHE-RSA-AES128-SHA" "ECDHE-RSA-AES256-SHA"
    "DHE-RSA-AES128-SHA256" "DHE-RSA-AES256-SHA256"
    "DHE-RSA-AES128-SHA" "DHE-RSA-AES256-SHA"
    "AES128-GCM-SHA256" "AES256-GCM-SHA384"
    "AES128-SHA256" "AES256-SHA256" "AES128-SHA" "AES256-SHA")
  "Every RSA-certificate suite cl-tls offers that OpenSSL also supports")

(def-interop-test client-default
  (client-exchange))

(def-interop-test client-cipher-suites
  (dolist (cipher *rsa-suites*)
    (client-exchange :cipher cipher)))

(def-interop-test client-curves
  (dolist (groups '("X25519" "P-256" "P-384"))
    (client-exchange :cipher "ECDHE-RSA-AES128-GCM-SHA256" :groups groups)))

(def-interop-test server-default
  (server-exchange :expected-key "X25519"))

(def-interop-test server-cipher-suites
  (dolist (cipher *rsa-suites*)
    (server-exchange :cipher cipher)))

(def-interop-test server-curves
  (loop for (groups key) in '(("X25519" "X25519") ("P-256" "ECDH, prime256v1")
			      ("P-384" "ECDH, secp384r1") ("P-384:P-256:X25519" "X25519"))
	do (server-exchange :cipher "ECDHE-RSA-AES256-GCM-SHA384"
			    :groups groups :expected-key key)))

(def-interop-test renegotiation-by-server
  "s_server's r command: a HelloRequest to the cl-tls client"
  (let ((port (next-port)))
    (with-openssl (server (s-server-arguments port))
      (when (is-true (wait-for server (containing "ACCEPT")))
	(multiple-value-bind (reader writer closer socket) (connect port)
	  (unwind-protect
	       (when (is-true reader)
		 (funcall writer (babel:string-to-octets (format nil "before~%")))
		 (is-true (wait-for server (containing "before")))
		 ;; The renegotiation completes while the client reads.
		 ;; s_server ignores the rest of a line starting with r, so
		 ;; the data goes separately, once it has finished.
		 (let ((reply (in-background (lambda () (read-string reader)))))
		   (send-line server "r")
		   (is-true (wait-for server (containing "SSL_do_handshake -> 1"))
			    "Renegotiation did not complete")
		   (send-line server "after")
		   (is (equal "after" (funcall reply))))
		 (funcall writer (babel:string-to-octets (format nil "again~%")))
		 (is-true (wait-for server (containing "again")))
		 (funcall closer))
	    (usocket:socket-close socket)))))))

(def-interop-test renegotiation-by-client
  "s_client's R command: a new ClientHello to the cl-tls server"
  (initialize-test-listener)
  (let* ((port (next-port))
	 (server (start-echo-server port)))
    (with-openssl (client (s-client-arguments port))
      (when (is-true (wait-for client (containing "Secure Renegotiation IS supported")))
	(send-line client "first")
	(is-true (wait-for client (containing "echo:first")))
	(send-line client "R")
	(is-true (wait-for client (containing "RENEGOTIATING")))
	(send-line client "second")
	(is-true (wait-for client (containing "echo:second"))
		 "No data after renegotiation: ~A" (openssl-output-so-far client))))
    (is (eql :closed (funcall server)))))

(def-interop-test client-certificate-to-openssl
  (let ((port (next-port)))
    (with-openssl (server (s-server-arguments port "-Verify" 1 "-verify_return_error"
					      "-CAfile" (fixture "root.pem")))
      (when (is-true (wait-for server (containing "ACCEPT")))
	(multiple-value-bind (reader writer closer socket)
	    (connect port :certificate (fixture "client.pem")
			  :private-key (fixture "client.key"))
	  (unwind-protect
	       (when (is-true reader)
		 (funcall writer (babel:string-to-octets (format nil "authenticated~%")))
		 (is-true (wait-for server (containing "subject=CN=Test Client")))
		 (is-true (wait-for server (containing "authenticated")))
		 (funcall closer))
	    (usocket:socket-close socket)))))))

(def-interop-test client-certificate-from-openssl
  (initialize-test-listener :ca-certificates (fixture "root.pem")
			    :require-authentication-p t)
  ;; With a certificate
  (let* ((port (next-port))
	 (server (start-echo-server port)))
    (with-openssl (client (s-client-arguments port "-cert" (fixture "client.pem")
					      "-key" (fixture "client.key")))
      (when (is-true (wait-for client (containing "Verify return code: 0 (ok)")))
	(send-line client "authenticated")
	(is-true (wait-for client (containing "echo:authenticated")))))
    (is (eql :closed (funcall server))))
  ;; Without one: refused
  (let* ((port (next-port))
	 (server (start-echo-server port)))
    (with-openssl (client (s-client-arguments port))
      (is-true (wait-for client (containing "alert handshake failure"))))
    (is (typep (funcall server) 'error))))

(defparameter *concurrent-connections* 4)

(def-interop-test concurrent-clients
  "Several cl-tls clients handshaking at once, each with its own s_server"
  (let* ((ports (loop repeat *concurrent-connections* collect (next-port)))
	 (servers (mapcar (lambda (port) (start-openssl (s-server-arguments port))) ports)))
    (unwind-protect
	 (when (every (lambda (server) (wait-for server (containing "ACCEPT"))) servers)
	   (let ((clients
		   (loop for port in ports
			 for i from 0
			 collect (let ((port port) (i i))
				   (in-background
				    (lambda ()
				      (multiple-value-bind (reader writer closer socket) (connect port)
					(unwind-protect
					     (when reader
					       (funcall writer (babel:string-to-octets
								(format nil "client ~D~%" i)))
					       (funcall closer)
					       :ok)
					  (usocket:socket-close socket)))))))))
	     (loop for client in clients
		   for server in servers
		   for i from 0
		   do (let ((result (funcall client)))
			(is (eql :ok result) "Client ~D: ~S" i result))
		      (is-true (wait-for server (containing (format nil "client ~D" i)))))))
      (mapc #'stop-openssl servers))))

(def-interop-test concurrent-servers
  "Several s_clients handshaking at once with the cl-tls server"
  (initialize-test-listener)
  (let* ((ports (loop repeat *concurrent-connections* collect (next-port)))
	 (servers (mapcar #'start-echo-server ports))
	 (clients (mapcar (lambda (port) (start-openssl (s-client-arguments port))) ports)))
    (unwind-protect
	 (loop for client in clients
	       for i from 0
	       do (when (is-true (wait-for client (containing "Verify return code: 0 (ok)"))
				 "Client ~D: handshake failed" i)
		    (send-line client (format nil "client ~D" i))
		    (is-true (wait-for client (containing (format nil "echo:client ~D" i))))))
      (mapc #'stop-openssl clients))
    (loop for server in servers
	  for i from 0
	  do (let ((result (funcall server)))
	       (is (eql :closed result) "Server ~D: ~S" i result)))))

;;; ECDSA certificates

(defparameter *ecdsa-suites*
  '("ECDHE-ECDSA-AES128-GCM-SHA256" "ECDHE-ECDSA-AES256-GCM-SHA384"
    "ECDHE-ECDSA-AES128-SHA256" "ECDHE-ECDSA-AES256-SHA384"
    "ECDHE-ECDSA-AES128-SHA" "ECDHE-ECDSA-AES256-SHA"))

(def-interop-test client-ecdsa-suites
  "cl-tls client, s_server with a P-256 certificate"
  (let ((*server-certificate* "server-ecdsa"))
    (client-exchange)
    (dolist (cipher *ecdsa-suites*)
      (client-exchange :cipher cipher))))

(def-interop-test server-ecdsa-suites
  "cl-tls server with a P-256 certificate"
  (let ((*server-certificate* "server-ecdsa"))
    (server-exchange :expected-key "X25519")
    (dolist (cipher *ecdsa-suites*)
      (server-exchange :cipher cipher))))

(def-interop-test ecdsa-client-certificates
  "A P-384 client certificate (key in SEC1 form), both ways"
  (let ((port (next-port)))
    (with-openssl (server (s-server-arguments port "-Verify" 1 "-verify_return_error"
					      "-CAfile" (fixture "root.pem")))
      (when (is-true (wait-for server (containing "ACCEPT")))
	(multiple-value-bind (reader writer closer socket)
	    (connect port :certificate (fixture "client-ecdsa.pem")
			  :private-key (fixture "client-ecdsa.key"))
	  (unwind-protect
	       (when (is-true reader)
		 (funcall writer (babel:string-to-octets (format nil "authenticated~%")))
		 (is-true (wait-for server (containing "subject=CN=Test EC Client")))
		 (is-true (wait-for server (containing "authenticated")))
		 (funcall closer))
	    (usocket:socket-close socket))))))
  (initialize-test-listener :ca-certificates (fixture "root.pem")
			    :require-authentication-p t)
  (let* ((port (next-port))
	 (server (start-echo-server port)))
    (with-openssl (client (s-client-arguments port "-cert" (fixture "client-ecdsa.pem")
					      "-key" (fixture "client-ecdsa.key")))
      (when (is-true (wait-for client (containing "Verify return code: 0 (ok)")))
	(send-line client "authenticated")
	(is-true (wait-for client (containing "echo:authenticated")))))
    (is (eql :closed (funcall server)))))

;;; Diffie-Hellman groups

(def-interop-test client-rejects-small-dh-group
  "A server offering a 1024-bit DH group is refused (insufficient_security)"
  (let ((port (next-port)))
    (with-openssl (server (s-server-arguments port "-dhparam" (fixture "dh1024.pem")
					      "-cipher" "DHE-RSA-AES128-GCM-SHA256:@SECLEVEL=0"))
      (when (is-true (wait-for server (containing "ACCEPT")))
	(multiple-value-bind (reader writer closer socket) (connect port)
	  (declare (ignore writer closer))
	  (unwind-protect
	       (progn
		 (is-false reader "Handshake with a 1024-bit group succeeded")
		 (is-true (wait-for server (containing "insufficient security"))
			  "No insufficient_security alert: ~A" (openssl-output-so-far server)))
	    (usocket:socket-close socket)))))))

(def-interop-test server-default-dh-group
  "Without :dh-params, the cl-tls server uses the 2048-bit ffdhe2048 group"
  (server-exchange :cipher "DHE-RSA-AES128-GCM-SHA256"
		   :expected-key "DH, 2048 bits"
		   :listener-options (list :dh-params nil)))

;;; TLS 1.3

(defmacro def-tls13-test (name &body body)
  `(def-interop-test ,name
     (let ((*openssl-version* "-tls1_3"))
       ,@body)))

(defparameter *tls13-suites* '("TLS_AES_128_GCM_SHA256" "TLS_AES_256_GCM_SHA384"))

(def-tls13-test tls13-client
  (client-exchange)
  (dolist (cipher *tls13-suites*)
    (client-exchange :cipher cipher)))

(def-tls13-test tls13-client-groups
  "X25519 needs one round trip; P-256 and P-384 a HelloRetryRequest, as
cl-tls first sends an X25519 share only"
  (dolist (groups '("X25519" "P-256" "P-384"))
    (client-exchange :groups groups)))

(def-tls13-test tls13-client-ecdsa
  (let ((*server-certificate* "server-ecdsa"))
    (client-exchange)))

(def-tls13-test tls13-server
  (server-exchange :expected-key "X25519")
  (dolist (cipher *tls13-suites*)
    (server-exchange :cipher cipher)))

(def-tls13-test tls13-server-groups
  "Client shares for P-256 and P-384 are used directly. With only an
X25519MLKEM768 share, which cl-tls does not support, it asks for P-384 with
a HelloRetryRequest."
  (loop for (groups key) in '(("P-256" "ECDH, prime256v1") ("P-384" "ECDH, secp384r1")
			      ("X25519MLKEM768:P-384" "ECDH, secp384r1"))
	do (server-exchange :groups groups :expected-key key)))

(def-tls13-test tls13-server-ecdsa
  (let ((*server-certificate* "server-ecdsa"))
    (server-exchange)))

(def-tls13-test tls13-client-certificates
  "RSA and ECDSA client certificates, both ways"
  (dolist (client '("client" "client-ecdsa"))
    (let ((port (next-port))
	  (subject (if (equal client "client") "CN=Test Client" "CN=Test EC Client")))
      (with-openssl (server (s-server-arguments port "-Verify" 1 "-verify_return_error"
						"-CAfile" (fixture "root.pem")))
	(when (is-true (wait-for server (containing "ACCEPT")))
	  (multiple-value-bind (reader writer closer socket)
	      (connect port :certificate (fixture (format nil "~A.pem" client))
			    :private-key (fixture (format nil "~A.key" client)))
	    (unwind-protect
		 (when (is-true reader "~A: handshake failed" client)
		   (funcall writer (babel:string-to-octets (format nil "authenticated~%")))
		   (is-true (wait-for server (containing (format nil "subject=~A" subject))))
		   (is-true (wait-for server (containing "authenticated")))
		   (funcall closer))
	      (usocket:socket-close socket))))))
    (initialize-test-listener :ca-certificates (fixture "root.pem")
			      :require-authentication-p t)
    (let* ((port (next-port))
	   (server (start-echo-server port)))
      (with-openssl (openssl (s-client-arguments port
						 "-cert" (fixture (format nil "~A.pem" client))
						 "-key" (fixture (format nil "~A.key" client))))
	(when (is-true (wait-for openssl (containing "Verify return code: 0 (ok)")))
	  (send-line openssl "authenticated")
	  (is-true (wait-for openssl (containing "echo:authenticated"))
		   "~A: no echo: ~A" client (openssl-output-so-far openssl))))
      (is (eql :closed (funcall server)))))
  ;; Required but not sent: certificate_required
  (initialize-test-listener :ca-certificates (fixture "root.pem")
			    :require-authentication-p t)
  (let* ((port (next-port))
	 (server (start-echo-server port)))
    (with-openssl (openssl (s-client-arguments port))
      (send-line openssl "hello")
      (is-true (wait-for openssl (containing "certificate required"))
	       "No certificate_required alert: ~A" (openssl-output-so-far openssl)))
    (is (typep (funcall server) 'error))))

(def-tls13-test tls13-key-update
  "KeyUpdate from either side, with and without update_requested"
  (let ((port (next-port)))
    ;; -msg shows when s_server sends its KeyUpdate
    (with-openssl (server (s-server-arguments port "-msg"))
      (when (is-true (wait-for server (containing "ACCEPT")))
	(multiple-value-bind (reader writer closer socket) (connect port)
	  (unwind-protect
	       (when (is-true reader)
		 (loop for (command line) in '(("k" "after k") ("K" "after K"))
		       for n from 1
		       do (let ((reply (in-background (lambda () (read-string reader)))))
			    (send-line server command)
			    (is-true (wait-for server (occurring ">>> TLS 1.3, Handshake [length 0005], KeyUpdate" n)))
			    (send-line server line)
			    (is (equal line (funcall reply)))
			    (funcall writer (babel:string-to-octets (format nil "~A back~%" line)))
			    (is-true (wait-for server (containing (format nil "~A back" line)))
				     "Nothing received after s_server's ~A" command)))
		 (funcall closer))
	    (usocket:socket-close socket))))))
  (initialize-test-listener)
  (let* ((port (next-port))
	 (server (start-echo-server port)))
    (with-openssl (client (s-client-arguments port))
      (when (is-true (wait-for client (containing "Verify return code: 0 (ok)")))
	(loop for (command line) in '(("k" "after k") ("K" "after K"))
	      for n from 1
	      do (send-line client command)
		 (is-true (wait-for client (occurring "KEYUPDATE" n)))
		 (send-line client line)
		 (is-true (wait-for client (containing (format nil "echo:~A" line)))
			  "No echo after s_client's ~A: ~A" command
			  (openssl-output-so-far client)))))
    (is (eql :closed (funcall server)))))

(def-interop-test version-negotiation
  "TLS 1.2 with peers limited to it; a failure when the versions do not meet"
  ;; cl-tls offering both, OpenSSL limited to 1.2 is covered by every TLS
  ;; 1.2 test above
  (let ((tls:*tls-versions* '(:tls1.2))
	(*openssl-version* "-tls1_3")
	(port (next-port)))
    (with-openssl (server (s-server-arguments port))
      (when (is-true (wait-for server (containing "ACCEPT")))
	(multiple-value-bind (reader writer closer socket) (connect port)
	  (declare (ignore writer closer))
	  (unwind-protect (is-false reader "TLS 1.2-only client connected to a TLS 1.3-only server")
	    (usocket:socket-close socket))))))
  (let ((tls:*tls-versions* '(:tls1.3)))
    (initialize-test-listener)
    (let* ((port (next-port))
	   (server (start-echo-server port)))
      (with-openssl (client (s-client-arguments port))
	(is-true (wait-for client (containing "protocol version"))
		 "No protocol_version alert: ~A" (openssl-output-so-far client)))
      (is (typep (funcall server) 'error)))))
