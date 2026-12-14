(require :asdf)
(asdf:initialize-source-registry
 `(:source-registry (:tree ,(make-pathname :name nil :type nil :defaults *load-truename*))
   :inherit-configuration))
(asdf:test-system "cl-quic-kit")
