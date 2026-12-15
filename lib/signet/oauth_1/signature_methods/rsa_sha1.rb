require "digest/sha1"
require "base64"
require "openssl"
require "signet"

module Signet # :nodoc:
  module OAuth1
    module RSASHA1
      def self.generate_signature base_string, client_credential_secret, _token_credential_secret
        private_key = OpenSSL::PKey::RSA.new client_credential_secret
        signature = private_key.sign OpenSSL::Digest.new("SHA1"), base_string
        # using strict_encode64 because the encode64 method adds newline characters after ever 60 chars
        Base64.strict_encode64(signature).strip
      end

      ##
      # Verifies a base64-encoded RSA-SHA1 signature against `base_string`
      # using the RSA public (or private) key in `client_credential_secret`.
      # Returns `false` for invalid signatures, non-string inputs, or
      # malformed, non-RSA, or encrypted keys.
      #
      # @private
      def self.verify_signature base_string, client_credential_secret,
                                _token_credential_secret, signature
        return false unless client_credential_secret.is_a?(String) &&
                            !client_credential_secret.empty?
        return false unless signature.is_a? String
        raw_signature = Base64.strict_decode64 signature
        key = OpenSSL::PKey::RSA.new client_credential_secret, ""
        key.verify OpenSSL::Digest.new("SHA1"), raw_signature, base_string
      rescue ArgumentError, OpenSSL::PKey::PKeyError
        false
      end
    end
  end
end
