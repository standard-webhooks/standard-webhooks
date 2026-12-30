# frozen_string_literal: true

require "json"
require "openssl"
require "base64"
require "uri"

module StandardWebhooks
  class Webhook
    include TimestampVerification

    # `secret` is the key as an array of bytes, used as-is.
    def self.new_using_raw_bytes(secret)
      new(raw_secret: secret.pack("C*"))
    end

    # `secret` is the base64-encoded signing secret, with or without the `whsec_` prefix.
    # Pass `raw_secret:` instead to use a binary string as the key as-is.
    def initialize(secret = nil, raw_secret: nil)
      if !secret.nil? && !raw_secret.nil?
        raise ArgumentError, "pass either secret or raw_secret, not both"
      elsif !secret.nil?
        @secret = Base64.decode64(secret.delete_prefix(SECRET_PREFIX))
      elsif !raw_secret.nil?
        @secret = raw_secret.b
      else
        raise ArgumentError, "must pass secret or raw_secret"
      end

      if @secret.empty?
        raise EmptyWebhookSecretError, "Webhook secret must not be blank"
      end
    end

    def verify(payload, headers)
      msg_id = headers["webhook-id"]
      msg_signature = headers["webhook-signature"]
      msg_timestamp = headers["webhook-timestamp"]

      if !msg_signature || !msg_id || !msg_timestamp
        raise WebhookVerificationError, "Missing required headers"
      end

      verify_timestamp(msg_timestamp)

      signature = sign(msg_id, msg_timestamp, payload)

      # As bytes: header values can be in any encoding, and not always valid.
      passed_signatures = msg_signature.b.split(" ")
      matched = passed_signatures.any? do |versioned_signature|
        ::StandardWebhooks.secure_compare(versioned_signature, signature)
      end

      unless matched
        raise WebhookVerificationError, "No matching signature found"
      end

      JSON.parse(payload)
    end

    def sign(msg_id, timestamp, payload)
      begin
        timestamp = Integer(timestamp)
      rescue
        raise WebhookSigningError, "Invalid timestamp"
      end

      # As bytes, so the ID and the payload can be in different encodings.
      to_sign = "#{msg_id}.#{timestamp}.".b + payload.to_s.b
      signature = Base64.encode64(OpenSSL::HMAC.digest(OpenSSL::Digest.new("sha256"), @secret, to_sign)).strip

      "v1,#{signature}"
    end

    # Calculate the response to an endpoint verification challenge. Takes the value of the
    # `webhook-challenge` request header and returns the value for the
    # `webhook-challenge-response` response header.
    def endpoint_verification_response(challenge)
      verification_key = OpenSSL::HMAC.digest(OpenSSL::Digest.new("sha256"), @secret, "wev-v1")
      digest = OpenSSL::HMAC.digest(OpenSSL::Digest.new("sha256"), verification_key, challenge)
      signature = Base64.encode64(digest).strip

      "v1,#{signature}"
    end

    # Verify the response to an endpoint verification challenge. Takes the challenge sent in
    # the `webhook-challenge` request header and the value of the `webhook-challenge-response`
    # response header. Raises WebhookVerificationError if no matching signature is found.
    def verify_endpoint_verification_response(challenge, header)
      signature = endpoint_verification_response(challenge)

      unless ::StandardWebhooks.secure_compare(header, signature)
        raise WebhookVerificationError, "No matching signature found"
      end
    end

    SECRET_PREFIX = "whsec_"
    private_constant :SECRET_PREFIX
  end
end
