;; PKCS#3

(in-package :cl-tls)

(defclass dh-params ()
  ((p :initarg :p :reader prime-modulus :type integer)
   (g :initarg :g :reader generator :type integer)))

(defun strong-random-range (a b)
  "Generate a random integer between a and b, inclusive"
  (do* ((r 0 (+ r (ironclad:strong-random (- b r)))))
       ((<= a r b) r)))

(defparameter +ffdhe2048+
  (make-instance
   'dh-params
   :p (parse-integer
       (concatenate
	'string
     "FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1D8B9C583CE2D3695"
     "A9E13641146433FBCC939DCE249B3EF97D2FE363630C75D8F681B202AEC4617A"
     "D3DF1ED5D5FD65612433F51F5F066ED0856365553DED1AF3B557135E7F57C935"
     "984F0C70E0E68B77E2A689DAF3EFE8721DF158A136ADE73530ACCA4F483A797A"
     "BC0AB182B324FB61D108A94BB2C8E3FBB96ADAB760D7F4681D4F42A3DE394DF4"
     "AE56EDE76372BB190B07A7C8EE0A6D709E02FCE1CDF7E2ECC03404CD28342F61"
     "9172FE9CE98583FF8E4F1232EEF28183C3FE3B1B4C6FAD733BB5FCBC2EC22005"
     "C58EF1837D1683B2C6F34A26C1B2EFFA886B423861285C97FFFFFFFFFFFFFFFF")
       :radix 16)
   :g 2)
  "The ffdhe2048 group of RFC 7919: a safe prime with generator 2")

(defun generate-dh-params (&key p g)
  "DH parameters with prime P and generator G, or the RFC 7919 ffdhe2048
group if neither is given"
  (cond ((and p g) (make-instance 'dh-params :p p :g g))
	((or p g) (error "DH parameters need both a prime and a generator"))
	(t +ffdhe2048+)))

(defparameter *min-dh-prime-bits* 2048
  "Smallest DH prime accepted from a peer, in bits")

(defun check-dh-params (p g)
  "Check DH parameters received from a server (RFC 7457 2.9): P must be a
prime of at least *MIN-DH-PRIME-BITS* bits and 1 < G < P - 1"
  (unless (>= (integer-length p) *min-dh-prime-bits*)
    (error 'exception
	   :log (format nil "DH prime too small: ~D bits" (integer-length p))
	   :alert :insufficient-security))
  (unless (and (< 1 g (1- p))
	       (ironclad:prime-p p))
    (error 'exception
	   :log "Invalid DH parameters"
	   :alert :illegal-parameter)))

(defun check-dh-public-value (dh-params y)
  "A peer's DH public value must satisfy 1 < Y < P - 1 (Y = 1 or P - 1
would make the shared secret predictable)"
  (unless (< 1 y (1- (prime-modulus dh-params)))
    (error 'exception
	   :log "Invalid DH public value"
	   :alert :illegal-parameter)))

(defun make-dh-key-pair (dh-params &optional static)
  "Generate a Private/Public key pair"
  (with-slots (p g) dh-params
    (let* ((x (or static (strong-random-range 2 (- p 2))))
	   (y (ironclad:expt-mod g x p)))
      (values x y))))

(defun compute-shared-secret (dh-params secret-exp dh-public-value)
  "Generates the final secret, given the dh-params and the dh-public-value of the other party"
  (with-slots (p) dh-params
    (ironclad:expt-mod dh-public-value secret-exp p)))
