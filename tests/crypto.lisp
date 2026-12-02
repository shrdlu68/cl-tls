;;; Known-answer tests for the primitives cl-tls builds on, and validation
;;; of peer ECDH public values
(in-package :cl-tls/tests)

(def-suite :crypto :in :cl-tls)
(in-suite :crypto)

(test prf-sha256
  "The TLS 1.2 PRF with SHA-256 (widely used vector, checked against an
independent implementation)"
  (is (equalp (hex "e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a
                    6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab
                    4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff701
                    87347b66")
	      (tls::prf (hex "9bbe436ba940f017b17652849a71db35") "test label"
			(hex "a0ba9f936cda311827a6f796ffd5198c") 100))))

(test aes-gcm-test-case-4
  "AES-GCM test case 4 (McGrew & Viega), through cl-tls's TLS nonce
construction: 4-octet implicit IV + 8-octet explicit nonce"
  (let ((state (tls::make-cipher-state :key (hex "feffe9928665731c6d6a8f9467308308")
				       :fixed-iv (hex "cafebabe")))
	(explicit (hex "facedbaddecaf888"))
	(plaintext (hex "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72
                         1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39"))
	(aad (hex "feedfacedeadbeeffeedfacedeadbeefabaddad2"))
	(ciphertext (hex "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e
                          21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"))
	(tag (hex "5bc94fbc3221a5db94fae95ae7121a47")))
    (let ((mode (tls::make-gcm state explicit)))
      (is (equalp ciphertext (ironclad:encrypt-message mode plaintext :associated-data aad)))
      (is (equalp tag (ironclad:produce-tag mode))))
    (let ((mode (tls::make-gcm state explicit)))
      (is (equalp plaintext (ironclad:decrypt-message mode ciphertext :associated-data aad)))
      (is (equalp tag (ironclad:produce-tag mode))))))

(test x25519-rfc-7748
  "RFC 7748 section 6.1"
  (let ((alice (hex "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"))
	(alice-public (hex "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
	(bob (hex "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"))
	(bob-public (hex "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))
	(shared (hex "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")))
    (is (equalp shared (tls::ecdh-shared-secret
			:x25519 (ironclad:make-private-key :curve25519 :x alice) bob-public)))
    (is (equalp shared (tls::ecdh-shared-secret
			:x25519 (ironclad:make-private-key :curve25519 :x bob) alice-public)))))

(test x25519-invalid-public-values
  (let ((private-key (tls::ecdh-generate-key-pair :x25519)))
    (flet ((try (value)
	     (outcome (lambda () (tls::ecdh-shared-secret :x25519 private-key value)))))
      ;; A low-order point gives an all-zero secret (RFC 7748 6.1)
      (is (eql :illegal-parameter (try (make-array 32 :element-type '(unsigned-byte 8)
							:initial-element 0))))
      (is (eql :illegal-parameter (try (random-octets 31))))
      (is (eql :illegal-parameter (try (random-octets 33)))))))

(test nist-curves
  "Both sides agree on the x-coordinate; invalid points are rejected"
  (dolist (curve '(:secp256r1 :secp384r1))
    (multiple-value-bind (a a-public) (tls::ecdh-generate-key-pair curve)
      (multiple-value-bind (b b-public) (tls::ecdh-generate-key-pair curve)
	(let ((secret (tls::ecdh-shared-secret curve a b-public)))
	  (is (equalp secret (tls::ecdh-shared-secret curve b a-public)))
	  (is (= (length secret) (if (eql curve :secp256r1) 32 48))))
	(flet ((try (value)
		 (outcome (lambda () (tls::ecdh-shared-secret curve a value))))
	       (altered (index function)
		 (let ((value (copy-seq b-public)))
		   (setf (aref value index) (funcall function (aref value index)))
		   value)))
	  (is (eql :illegal-parameter
		   (try (altered (1- (length b-public)) (lambda (x) (logxor x 1)))))
	      "~A: point off the curve" curve)
	  (is (eql :illegal-parameter (try (altered 0 (constantly 2))))
	      "~A: not an uncompressed point" curve)
	  (is (eql :illegal-parameter (try (subseq b-public 0 33))) "~A: truncated" curve)
	  (is (eql :illegal-parameter (try (octets))) "~A: empty" curve))))))

(test ecdsa
  "Signatures verify only for their own digest, and r and s must lie in
[1, n-1]"
  (dolist (curve '(:secp256r1 :secp384r1))
    (multiple-value-bind (private-key public-key) (ironclad:generate-key-pair curve)
      (let* ((digest (ironclad:digest-sequence :sha256 (octets 1 2 3)))
	     (other (ironclad:digest-sequence :sha256 (octets 1 2 4)))
	     (signature (tls::ecdsa-sign private-key digest))
	     (n (tls::ecdsa-curve-order curve)))
	(flet ((signature (r s)
		 (tls::create-asn-sequence (list r :integer) (list s :integer))))
	  (is-true (tls::ecdsa-verify public-key digest signature) "~A" curve)
	  (is-false (tls::ecdsa-verify public-key other signature) "~A: other digest" curve)
	  (loop for (r s) in (list (list 0 0) (list 0 1) (list 1 0) (list n 1) (list 1 n))
		do (is-false (tls::ecdsa-verify public-key other (signature r s))
			     "~A: r = ~A, s = ~A accepted" curve
			     (if (eql r n) "n" r) (if (eql s n) "n" s)))
	  (is-false (tls::ecdsa-verify public-key digest (random-octets 72)) "~A: garbage" curve))))))

(test dh-parameters
  "Parameters and public values received from a peer (RFC 7457 2.9)"
  (let* ((ffdhe tls::+ffdhe2048+)
	 (p (tls::prime-modulus ffdhe)))
    (is (eq ffdhe (tls::generate-dh-params)) "The default group is ffdhe2048")
    (is (eql :ok (outcome (lambda () (tls::check-dh-params p 2)))))
    (is (eql :illegal-parameter (outcome (lambda () (tls::check-dh-params p 1)))))
    (is (eql :illegal-parameter (outcome (lambda () (tls::check-dh-params p (1- p))))))
    (is (eql :illegal-parameter (outcome (lambda () (tls::check-dh-params (+ p 2) 2))))
	"Composite modulus")
    (let ((small (second (first (second (multiple-value-list
					 (tls::parse-der
					  (cdr (first (tls::parse-pem
						       (tls::get-contents (fixture "dh1024.pem"))))))))))))
      (is (eql :insufficient-security (outcome (lambda () (tls::check-dh-params small 2))))
	  "1024-bit prime"))
    (dolist (y (list 0 1 (1- p) p))
      (is (eql :illegal-parameter (outcome (lambda () (tls::check-dh-public-value ffdhe y))))
	  "Public value ~A accepted" (cond ((eql y (1- p)) "p - 1") ((eql y p) "p") (t y))))
    (is (eql :ok (outcome (lambda () (tls::check-dh-public-value ffdhe 2)))))))

(test der-integers
  "DER INTEGERs are the shortest two's-complement encoding"
  (loop for (n expected) in '((0 (2 1 0)) (1 (2 1 1)) (127 (2 1 127)) (128 (2 2 0 128))
			      (255 (2 2 0 255)) (256 (2 2 1 0)) (32768 (2 3 0 128 0)))
	do (is (equalp (octets expected) (tls::asn-serialize n :integer)) "~D" n))
  (is (= (expt 2 255) (nth-value 1 (tls::parse-der (tls::asn-serialize (expt 2 255) :integer))))))

(test rsa-signature-length
  "RSA signatures are as long as the modulus even when they begin with zero
octets (about 1 in 256 does): peers reject shorter ones"
  (let* ((key (tls::get-private-key (fixture "server.key")))
	 (public-key (let ((n (getf (ironclad:destructure-private-key key) :n)))
		       (ironclad:make-public-key :rsa :n n :e 65537)))
	 (k (ceiling (integer-length (getf (ironclad:destructure-private-key key) :n)) 8))
	 ;; Find a message whose signature starts with a zero octet
	 (message (loop for i from 0
			for message = (tls::integer-to-octets i 4)
			when (zerop (aref (tls::rsassa-pkcs1.5-sign key message :sha256) 0))
			  return message
			when (> i 5000) return nil)))
    (when (is-true message "No signature with a leading zero octet found")
      (let ((signature (tls::rsassa-pkcs1.5-sign key message :sha256)))
	(is (= k (length signature)))
	(is-true (tls::rsassa-pkcs1.5-verify public-key message signature :sha256))))))
