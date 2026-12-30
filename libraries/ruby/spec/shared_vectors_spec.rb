# frozen_string_literal: true

require "json"
require "standardwebhooks"

vectors = JSON.parse(File.read(File.expand_path("../../../spec/test-vectors/vectors.json", __dir__), encoding: "utf-8"))
raise "Unsupported shared vector schema" unless vectors.fetch("schema_version") == 1
raise "Missing shared signature vectors" if vectors.fetch("cases").empty?
raise "Missing shared challenge vectors" if vectors.fetch("challenges").empty?

RSpec.describe "Shared verification vectors" do
  def shared_verifier(vector)
    config = vector.fetch("verifier")
    case vector.fetch("scheme")
    when "v1"
      StandardWebhooks::Webhook.new(config.fetch("secret"))
    when "v2a"
      StandardWebhooks::WebhookAsymmetric.new(config.fetch("endpoint_id"), config.fetch("public_keys"))
    else
      raise "Unknown signature scheme: #{vector.fetch('scheme')}"
    end
  end

  vectors.fetch("cases").each do |vector|
    it "shared signature: #{vector.fetch('id')}" do
      allow(Time).to receive(:now).and_return(Time.at(vectors.fetch("now")))
      webhook = shared_verifier(vector)
      body = vector.fetch("body")

      # These shared cases test authentication, independently of JSON decoding.
      # Requiring the parse call also checks that accepted inputs reach the
      # post-verification step; rejected inputs must never reach it.
      case vector.fetch("expect")
      when "accept"
        expect(JSON).to receive(:parse).with(body).and_return(nil)
        expect { webhook.verify(body, vector.fetch("headers")) }.not_to raise_error
      when "reject"
        expect(JSON).not_to receive(:parse)
        expect { webhook.verify(body, vector.fetch("headers")) }.to raise_error(StandardWebhooks::WebhookVerificationError)
      else
        raise "Unknown expected outcome: #{vector.fetch('expect')}"
      end
    end
  end

  vectors.fetch("challenges").each do |vector|
    it "shared challenge: #{vector.fetch('id')}" do
      expect(shared_verifier(vector).endpoint_verification_response(vector.fetch("challenge"))).to eq(vector.fetch("response"))
    end
  end
end
