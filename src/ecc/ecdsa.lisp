;; ECDSA over P-256 and P-384 (FIPS 186-4), on top of Ironclad, with the
;; DER signature encoding used by X.509 and TLS (RFC 5480, RFC 8422)
(in-package :cl-tls)

(defparameter *ecdsa-curves* '(:secp256r1 :secp384r1)
  "Curves supported for ECDSA keys")

(defun ecdsa-curve-octets (curve)
  "Length of a scalar or coordinate on CURVE"
  (ecase curve (:secp256r1 32) (:secp384r1 48)))

(defun ecdsa-curve-order (curve)
  (ecase curve
    (:secp256r1 ironclad::+secp256r1-l+)
    (:secp384r1 ironclad::+secp384r1-l+)))

(defun ecdsa-key-curve (key)
  "The curve of an Ironclad ECDSA public or private key, NIL if not one"
  (typecase key
    ((or ironclad::secp256r1-public-key ironclad::secp256r1-private-key) :secp256r1)
    ((or ironclad::secp384r1-public-key ironclad::secp384r1-private-key) :secp384r1)))

(defun make-ecdsa-public-key (curve point)
  "An Ironclad public key for POINT, an uncompressed point on CURVE, or NIL
if the curve is unsupported or the point invalid. Ironclad's point decoding
is compiled with safety 0 and does not check lengths, so that is done
first."
  (and (member curve *ecdsa-curves*)
       (= (length point) (1+ (* 2 (ecdsa-curve-octets curve))))
       (= (aref point 0) 4)
       (let ((point (coerce point '(simple-array (unsigned-byte 8) (*)))))
	 (handler-case
	     (progn
	       ;; Signals if the point is not on the curve
	       (ironclad::ec-decode-point curve point)
	       (ironclad:make-public-key curve :y point))
	   (error () nil)))))

(defun make-ecdsa-private-key (curve d &optional point)
  "An Ironclad private key from the scalar D (an octet vector)"
  (unless (member curve *ecdsa-curves*)
    (error "Unsupported ECDSA curve ~S" curve))
  (let* ((length (ecdsa-curve-octets curve))
	 (d (if (< (length d) length)
		(cat-vectors (make-octet-vector :length (- length (length d))) d)
		d)))
    (ironclad:make-private-key curve
			       :x (coerce d '(simple-array (unsigned-byte 8) (*)))
			       :y (and point
				       (coerce point '(simple-array (unsigned-byte 8) (*)))))))

(defun ecdsa-sign (private-key digest)
  "Sign DIGEST, returning a DER-encoded Ecdsa-Sig-Value SEQUENCE {r, s}"
  (let* ((curve (ecdsa-key-curve private-key))
	 (signature (ironclad:destructure-signature
		     curve
		     (ironclad:sign-message
		      private-key
		      (coerce digest '(simple-array (unsigned-byte 8) (*)))))))
    (create-asn-sequence
     (list (octets-to-integer (getf signature :r)) :integer)
     (list (octets-to-integer (getf signature :s)) :integer))))

(defun ecdsa-verify (public-key digest signature)
  "True if SIGNATURE, a DER-encoded Ecdsa-Sig-Value, is PUBLIC-KEY's
signature of DIGEST. Never signals. r and s are checked to lie in [1, n-1]
first (accepting r = s = 0 was the flaw of CVE-2022-21449; Ironclad only
checks r, s < n, and signals an error for s = 0)."
  (handler-case
      (let ((curve (ecdsa-key-curve public-key)))
	(multiple-value-bind (type contents) (parse-der signature)
	  (and curve
	       (eql type :sequence)
	       (= (length contents) 2)
	       (every (lambda (element) (asn-type-matches-p :integer element)) contents)
	       (let ((r (second (first contents)))
		     (s (second (second contents)))
		     (n (ecdsa-curve-order curve))
		     (length (ecdsa-curve-octets curve)))
		 (and (< 0 r n)
		      (< 0 s n)
		      (ironclad:verify-signature
		       public-key
		       (coerce digest '(simple-array (unsigned-byte 8) (*)))
		       (cat-vectors (integer-to-octets r length)
				    (integer-to-octets s length))))))))
    (error () nil)))
