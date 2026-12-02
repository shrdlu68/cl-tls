(defpackage :cl-tls/tests
  (:use :cl :fiveam)
  (:export #:run-tests))

(in-package :cl-tls/tests)

(def-suite :cl-tls :description "All cl-tls tests")

(defun run-tests ()
  "Run every test; true if they all pass"
  (run! :cl-tls))

;;; Helpers

(defparameter *fixtures*
  (asdf:system-relative-pathname :cl-tls "tests/fixtures/"))

(defun fixture (name)
  (namestring (merge-pathnames name *fixtures*)))

(defun certificate (name)
  "The decoded certificate in fixtures/NAME.pem"
  (first (tls::get-ca-certificates (fixture (format nil "~A.pem" name)))))

(defun octets (&rest parts)
  "Concatenate octet vectors, lists of octets and single octets into a
simple octet vector"
  (let ((out (fast-io:make-output-buffer)))
    (dolist (part parts)
      (if (integerp part)
	  (fast-io:fast-write-byte part out)
	  (fast-io:fast-write-sequence (coerce part '(vector (unsigned-byte 8))) out)))
    (coerce (fast-io:finish-output-buffer out) '(simple-array (unsigned-byte 8) (*)))))

(defun hex (string)
  "Octets from hexadecimal digits; whitespace is ignored"
  (ironclad:hex-string-to-byte-array
   (remove-if (lambda (char) (member char '(#\Space #\Tab #\Newline #\Return))) string)))

(defun random-octets (n)
  (tls::get-random-octets n))

(defun outcome (thunk)
  "Call THUNK. Return :OK, or the alert keyword of a cl-tls exception it
signals. Any other error is returned as (:CRASH type message), which tests
treat as a failure: bad input must produce an alert, never a crash."
  (handler-case (progn (funcall thunk) :ok)
    (tls::exception (e) (tls::alert e))
    (error (e) (list :crash (type-of e) (princ-to-string e)))))
