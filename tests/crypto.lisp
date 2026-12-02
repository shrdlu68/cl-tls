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
