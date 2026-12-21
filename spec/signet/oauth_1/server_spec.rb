# Copyright (C) 2011 The Yakima Herald-Republic.
#
#    Licensed under the Apache License, Version 2.0 (the "License");
#    you may not use this file except in compliance with the License.
#    You may obtain a copy of the License at
#
#        http://www.apache.org/licenses/LICENSE-2.0
#
#    Unless required by applicable law or agreed to in writing, software
#    distributed under the License is distributed on an "AS IS" BASIS,
#    WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#    See the License for the specific language governing permissions and
#    limitations under the License.
require "spec_helper"
require "net/http"
require "signet/oauth_1/server"
require "signet/oauth_1/client"
require "addressable/uri"
require "stringio"
require "openssl"
require "set"

def merge_body chunked_body
  merged_body = StringIO.new
  chunked_body.each do |chunk|
    merged_body.write chunk
  end
  merged_body.string
end

def make_oauth_signature_header real_headers = {}
  [oauth_headers({ "oauth_signature" => "oauth_signature" }.merge(real_headers))]
end

def make_oauth_token_header real_headers = {}
  [oauth_headers({ "oauth_token" => "oauth_token" }.merge(real_headers))]
end

def oauth_headers real_headers = {}
  headers = {}
  %w[oauth_consumer_key oauth_timestamp oauth_nonce].each do |key|
    headers[key] = key
  end
  headers["oauth_signature_method"] = "HMAC-SHA1"
  headers["oauth_version"] = "1.0"
  headers.merge! real_headers
  ["Authorization", ::Signet::OAuth1.generate_authorization_header(headers, nil)]
end

def make_temporary_credential_request client, callback = nil, uri = nil, realm = nil
  client.callback = callback if callback
  client.temporary_credential_uri = uri || "http://photos.example.net/initiate"
  client.generate_temporary_credential_request realm: realm
end

def make_token_credential_request client, verifier, realm = nil, uri = nil
  client.token_credential_uri = uri || "http://photos.example.net/token"
  client.generate_token_credential_request(verifier: verifier,
                                           realm:    realm)
end

def make_resource_request client, real_request = {}, realm = nil
  client.generate_authenticated_request(
    method:  real_request[:method] || "GET",
    uri:     real_request[:uri] || "http://photos.example.net/photos",
    body:    real_request[:body],
    headers: real_request[:headers],
    realm:   realm
  )
end


describe Signet::OAuth1::Server, "unconfigured" do
  before do
    @server = Signet::OAuth1::Server.new
  end
  it "should not have a client_credential Proc" do
    expect(@server.client_credential).to eq nil
  end
  it "should not have a token_credential Proc" do
    expect(@server.token_credential).to eq nil
  end
  it "should not have a nonce_timestamp Proc" do
    expect(@server.nonce_timestamp).to eq nil
  end
  it "should not have a verifier Proc" do
    expect(@server.verifier).to eq nil
  end
end


describe Signet::OAuth1::Server, "configured" do
  before do
    @server = Signet::OAuth1::Server.new
    @client_credential_key = "dpf43f3p2l4k3l03"
    @client_credential_secret = "kd94hf93k423kf44"
    @token_credential_key = "nnch734d00sl2jdk"
    @token_credential_secret = "pfkkdhi9sl3r4s00"
    @temporary_credential_key = "hh5s93j4hdidpola"
    @temporary_credential_secret = "hdhd0244k9j7ao03"
    @verifier = "hfdp7dh39dks9884"

    @server.client_credential =
      lambda do |x|
        x.nil? ? nil : Signet::OAuth1::Credential.new(@client_credential_key,
                                                      @client_credential_secret)
      end
    @server.token_credential =
      lambda do |x|
        x.nil? ? nil : Signet::OAuth1::Credential.new(@token_credential_key,
                                                      @token_credential_secret)
      end
    @server.temporary_credential =
      lambda do |x|
        x.nil? ? nil : Signet::OAuth1::Credential.new(@temporary_credential_key,
                                                      @temporary_credential_secret)
      end
    @server.nonce_timestamp =
      lambda do |nonce, timestamp|
        !(nonce.nil? && timestamp.nil?)
      end
    @server.verifier = ->(x) { x == @verifier }
  end

  it "should raise an error if the client credential Proc is not set" do
    @server.client_credential = nil
    expect(lambda do
      @server.authenticate_resource_request
    end).to raise_error(ArgumentError)
  end

  it "should raise an error if the token credential Proc is not set" do
    @server.token_credential = nil
    expect(lambda do
      @server.authenticate_resource_request
    end).to raise_error(ArgumentError)
  end

  it "should raise an error if the temporary token credential Proc is not set" do
    @server.temporary_credential = nil
    expect(lambda do
      @server.authenticate_token_credential_request
    end).to raise_error(ArgumentError)
  end

  it "should raise an error if the verifier Proc is not set for a token request" do
    @server.verifier = nil
    expect(lambda do
      @server.authenticate_token_credential_request
    end).to raise_error(ArgumentError)
  end

  it "should raise an error if no request is provided" do
    expect(lambda do
      @server.authenticate_resource_request
    end).to raise_error(ArgumentError)
  end

  it "should raise an error if a bogus request is provided" do
    expect(lambda do
      @server.authenticate_resource_request(
        request: Faraday::Request.new
      )
    end).to raise_error(ArgumentError)
  end

  it "should raise an error if no Authentication header is provided" do
    expect(lambda do
      @server.authenticate_resource_request(
        method:  "GET",
        uri:     "https://photos.example.net/photos",
        headers: [["Authorization", ""]],
        body:    ""
      )
    end).to raise_error(Signet::MalformedAuthorizationError)
  end

  it "should raise an error if no URI is provided" do
    expect(lambda do
      @server.authenticate_resource_request(
        method:  "GET",
        headers: [],
        body:    ""
      )
    end).to raise_error(ArgumentError)
  end

  it "should reject a request with the wrong signature method" do
    bad_method = "FOO"
    expect(lambda do
      @server.authenticate_resource_request(
        method:  "GET",
        uri:     "http://photos.example.net/photos",
        headers: make_oauth_token_header("oauth_signature_method"=>bad_method)
      )
    end).to raise_error(NotImplementedError,
                        "Unsupported signature method: #{bad_method}")
  end


  describe "calling find_temporary_credential" do
    it "should return a Signet credential if the Proc provides one" do
      @server.temporary_credential =
        lambda do |x|
          x.nil? ? nil : Signet::OAuth1::Credential.new(
            @temporary_credential_key, @temporary_credential_secret
          )
        end
      expect(@server.find_temporary_credential(@temporary_credential_key)).to eq(
        Signet::OAuth1::Credential.new(@temporary_credential_key,
                                       @temporary_credential_secret)
      )
    end
    it "should return a Signet credential if the Proc provides a key/secret pair" do
      @server.temporary_credential =
        lambda do |_x|
          { key: @temporary_credential_key, secret: @temporary_credential_secret }
        end
      expect(@server.find_temporary_credential(@temporary_credential_key)).to eq(
        Signet::OAuth1::Credential.new(@temporary_credential_key,
                                       @temporary_credential_secret)
      )
    end
    it "should return a Signet credential if the Proc provides " \
       "a key/secret Enumerable" do
      @server.temporary_credential =
        lambda do |_x|
          [@temporary_credential_key, @temporary_credential_secret]
        end
      expect(@server.find_temporary_credential(@temporary_credential_key)).to eq(
        Signet::OAuth1::Credential.new(@temporary_credential_key,
                                       @temporary_credential_secret)
      )
    end

    it "should return nil if the Proc does not provide a usable response" do
      @server.temporary_credential = ->(_x) { nil }
      expect(@server.find_temporary_credential(@temporary_credential_key)).to eq nil
    end
  end


  describe "calling find_client_credential" do
    it "should return a Signet credential if the Proc provides one" do
      @server.client_credential =
        lambda do |x|
          x.nil? ? nil : Signet::OAuth1::Credential.new(@client_credential_key,
                                                        @client_credential_secret)
        end
      expect(@server.find_client_credential(@client_credential_key)).to eq(
        Signet::OAuth1::Credential.new(@client_credential_key,
                                       @client_credential_secret)
      )
    end
    it "should return a Signet credential if the Proc provides a key/secret pair" do
      @server.client_credential =
        lambda do |_x|
          { key: @client_credential_key, secret: @client_credential_secret }
        end
      expect(@server.find_client_credential(@client_credential_key)).to eq(
        Signet::OAuth1::Credential.new(@client_credential_key,
                                       @client_credential_secret)
      )
    end
    it "should return a Signet credential if the Proc provides " \
       "a key/secret Enumerable" do
      @server.client_credential =
        lambda do |_x|
          [@client_credential_key, @client_credential_secret]
        end
      expect(@server.find_client_credential(@client_credential_key)).to eq(
        Signet::OAuth1::Credential.new(@client_credential_key,
                                       @client_credential_secret)
      )
    end

    it "should return nil if the Proc does not provide a usable response" do
      @server.client_credential = ->(_x) { nil }
      expect(@server.find_client_credential(@client_credential_key)).to be_nil
    end
  end


  describe "calling find_token_credential" do
    it "should return a Signet credential if the Proc provides one" do
      @server.token_credential =
        lambda do |x|
          x.nil? ? nil : Signet::OAuth1::Credential.new(@token_credential_key,
                                                        @token_credential_secret)
        end
      expect(@server.find_token_credential(@token_credential_key)).to eq(
        Signet::OAuth1::Credential.new(@token_credential_key,
                                       @token_credential_secret)
      )
    end

    it "should return a Signet credential if the Proc provides a key/secret pair" do
      @server.token_credential =
        lambda do |_x|
          { key: @token_credential_key, secret: @token_credential_secret }
        end
      expect(@server.find_token_credential(@token_credential_key)).to eq(
        Signet::OAuth1::Credential.new(@token_credential_key,
                                       @token_credential_secret)
      )
    end

    it "should return a Signet credential if the Proc provides " \
       "a key/secret Enumerable" do
      @server.token_credential =
        lambda do |_x|
          [@token_credential_key, @token_credential_secret]
        end
      expect(@server.find_token_credential(@token_credential_key)).to eq(
        Signet::OAuth1::Credential.new(@token_credential_key,
                                       @token_credential_secret)
      )
    end

    it "should return nil if the Proc does not provide a usable response" do
      @server.token_credential = ->(_x) { nil }
      expect(@server.find_token_credential(@token_credential_key)).to be_nil
    end
  end


  describe "calling find_verifier" do
    it "should return false if server verifier returns false" do
      @server.verifier = ->(_x) { false }
      expect(@server.find_verifier(@verifier)).to eq false
    end
    it "should return false if server verifier returns nil" do
      @server.verifier = ->(_x) { nil }
      expect(@server.find_verifier(@verifier)).to eq false
    end
    it "should return true if server verifier returns a random object" do
      @server.verifier = ->(x) { x.succ }
      expect(@server.find_verifier(@verifier)).to eq true
    end
  end

  describe "calling validate_nonce_timestamp" do
    it "should return false if nonce_timestamp Proc returns false" do
      @server.nonce_timestamp = ->(_n, _t) { false }
      expect(@server.validate_nonce_timestamp("nonce", "timestamp")).to be false
    end
    it "should return false if nonce_timestamp Proc returns nil" do
      @server.nonce_timestamp = ->(_n, _t) { nil }
      expect(@server.validate_nonce_timestamp("nonce", "timestamp")).to be false
    end
    it "should return true if nonce_timestamp Proc returns a random object" do
      @server.nonce_timestamp = ->(n, t) { n + t.to_s }
      expect(@server.validate_nonce_timestamp("nonce", "timestamp")).to be true
    end
  end


  describe "expecting a request for a temporary credential" do
    before do
      @client = Signet::OAuth1::Client.new(
        client_credential_key:    @client_credential_key,
        client_credential_secret: @client_credential_secret,
        temporary_credential_uri: "http://photos.example.net/initiate"
      )
    end

    it "should raise an error if the client credential Proc is not set" do
      @server.client_credential = nil
      expect(lambda do
        @server.authenticate_temporary_credential_request(
          request: make_temporary_credential_request(@client)
        )
      end).to raise_error(ArgumentError)
    end
    it "should reject an malformed request" do
      bad_request = make_temporary_credential_request @client, nil, "https://photos.example.net/photos"
      bad_request.headers["Authorization"].gsub!(/(OAuth)(.+)/, (Regexp.last_match 1).to_s)
      expect(lambda do
        @server.authenticate_temporary_credential_request(
          request: bad_request
        )
      end).to raise_error(Signet::MalformedAuthorizationError)
    end

    it "should call a user-supplied Proc to validate a nonce/timestamp pair" do
      nonce_callback = double "nonce"
      expect(nonce_callback).to receive(:call).once.with(
        an_instance_of(String), an_instance_of(String)
      ).and_return(true)

      @server.nonce_timestamp = nonce_callback
      @server.authenticate_temporary_credential_request(
        request: make_temporary_credential_request(@client)
      )
    end

    it "should return 'oob' for a valid request without an oauth_callback" do
      bad_request = make_temporary_credential_request @client
      expect(@server.authenticate_temporary_credential_request(
               request: bad_request
             )).to eq "oob"
    end
    it "should return the oauth_callback for a valid request " \
       "with an oauth_callback" do
      callback = "http://printer.example.com/ready"
      expect(@server.authenticate_temporary_credential_request(
               request: make_temporary_credential_request(@client, callback)
             )).to eq callback
    end
    it "should return false for an unauthenticated request" do
      bad_request = make_temporary_credential_request @client
      bad_request.headers["Authorization"].gsub!(/oauth_signature=\".+\"/,
                                                 "oauth_signature=\"foobar\"")
      expect(@server.authenticate_temporary_credential_request(
               request: bad_request
             )).to eq false
    end
    it "should return nil from #request_realm if no realm is provided" do
      req = make_temporary_credential_request @client
      expect(@server.request_realm(
               request: req
             )).to eq nil
    end

    describe "with a Realm provided" do
      it "should return the realm from #request_realm" do
        req = make_temporary_credential_request @client, nil, nil, "Photos"
        expect(@server.request_realm(
                 request: req
               )).to eq "Photos"
      end
      it 'should return "oob" with a valid request without an oauth_callback' do
        req = make_temporary_credential_request @client, nil, nil, "Photos"
        expect(@server.authenticate_temporary_credential_request(
                 request: req
               )).to eq "oob"
      end
    end
  end


  describe "expecting a request for a token credential" do
    before do
      @client = Signet::OAuth1::Client.new(
        client_credential_key:       @client_credential_key,
        client_credential_secret:    @client_credential_secret,
        temporary_credential_key:    @temporary_credential_key,
        temporary_credential_secret: @temporary_credential_secret,
        token_credential_uri:        "http://photos.example.net/token"
      )
      @return_hash = { client_credential:    Signet::OAuth1::Credential.new(@client_credential_key, @client_credential_secret),
                       temporary_credential: Signet::OAuth1::Credential.new(@temporary_credential_key, @temporary_credential_secret),
                       realm:                nil }
    end

    it "should reject an malformed request" do
      bad_request = make_token_credential_request @client, @verifier
      bad_request.headers["Authorization"].gsub!(/(OAuth)(.+)/, (Regexp.last_match 1).to_s)

      expect(lambda do
        @server.authenticate_token_credential_request(
          request: bad_request
        )
      end).to raise_error(Signet::MalformedAuthorizationError)
    end
    it "should call a user-supplied Proc to validate a nonce/timestamp pair" do
      nonce_callback = double "nonce"
      expect(nonce_callback).to receive(:call).once.with(
        an_instance_of(String), an_instance_of(String)
      ).and_return(true)
      @server.nonce_timestamp = nonce_callback
      @server.authenticate_token_credential_request(
        request: make_token_credential_request(@client, @verifier)
      )
    end
    it "should return an informational hash for a valid request" do
      expect(@server.authenticate_token_credential_request(
               request: make_token_credential_request(@client, @verifier)
             )).to eq @return_hash
    end
    it "should return nil for an unauthenticated request" do
      bad_request = make_token_credential_request @client, @verifier
      bad_request.headers["Authorization"].gsub!(/oauth_signature=\".+\"/,
                                                 "oauth_signature=\"foobar\"")
      expect(@server.authenticate_token_credential_request(
               request: bad_request
             )).to eq nil
    end
    it "should call a user-supplied Proc to fetch the client credential" do
      client_cred = Signet::OAuth1::Credential.new(@client_credential_key,
                                                   @client_credential_secret)
      key_callback = double "client_cred"
      expect(key_callback).to receive(:call).at_least(:once).with(
        @client_credential_key
      ).and_return(client_cred)

      @server.client_credential = key_callback
      @server.authenticate_token_credential_request(
        request: make_token_credential_request(@client, @verifier)
      )
    end

    it "should call a user-supplied Proc to fetch the temporary token credential" do
      temp_cred = Signet::OAuth1::Credential.new(@temporary_credential_key,
                                                 @temporary_credential_secret)
      temp_callback = double "temp_cred"
      expect(temp_callback).to receive(:call).at_least(:once).with(
        @temporary_credential_key
      ).and_return(temp_cred)

      @server.temporary_credential = temp_callback
      @server.authenticate_token_credential_request(
        request: make_token_credential_request(@client, @verifier)
      )
    end
    it "should call a user-supplied Proc to validate the verifier" do
      verifier_callback = double "verifier"
      expect(verifier_callback).to receive(:call).once.with(
        @verifier
      ).and_return(true)

      @server.verifier = verifier_callback
      expect(@server.authenticate_token_credential_request(
               request: make_token_credential_request(@client, @verifier)
             )).to eq @return_hash
    end
    it "should return nil for a request with the wrong verifier" do
      expect(@server.authenticate_token_credential_request(
               request: make_token_credential_request(@client, "12345")
             )).to eq nil
    end
    it "should return nil from #request_realm if no realm is provided" do
      req = make_token_credential_request @client, @verifier
      expect(@server.request_realm(
               request: req
             )).to eq nil
    end

    describe "with a Realm provided" do
      before do
        @realm = "Photos"
        @return_hash[:realm] = @realm
      end
      it "should return the realm from #request_realm" do
        req = make_token_credential_request @client, @verifier, @realm
        expect(@server.request_realm(
                 request: req
               )).to eq @realm
      end
      it "should an informational hash with a valid request" do
        req = make_token_credential_request @client, @verifier, @realm
        expect(@server.authenticate_token_credential_request(
                 request: req
               )).to eq @return_hash
      end
    end

    describe "without calling the verifier Proc" do
      before do
        verifier_callback = double "verifier"
        expect(verifier_callback).not_to receive(:call)
        @server.verifier = verifier_callback
      end
      it "should return nil for a request without a verifier" do
        # A resource request signed with the temporary credential is a
        # correctly signed token credential request without an oauth_verifier.
        @client.token_credential = @client.temporary_credential
        req = make_resource_request(
          @client, method: "POST", uri: @client.token_credential_uri
        )
        expect(@server.authenticate_token_credential_request(
                 request: req
               )).to eq nil
      end
      it "should return nil for a request with an empty verifier" do
        expect(@server.authenticate_token_credential_request(
                 request: make_token_credential_request(@client, "")
               )).to eq nil
      end
      it "should return nil for a request signed with the wrong secret" do
        @client.temporary_credential_secret = "wrong secret"
        expect(@server.authenticate_token_credential_request(
                 request: make_token_credential_request(@client, @verifier)
               )).to eq nil
      end
    end
  end


  describe "expecting a request for a protected resource" do
    before :each do
      @client = Signet::OAuth1::Client.new(
        client_credential_key:    @client_credential_key,
        client_credential_secret: @client_credential_secret,
        token_credential_key:     @token_credential_key,
        token_credential_secret:  @token_credential_secret
      )
      @return_hash = { client_credential: Signet::OAuth1::Credential.new(@client_credential_key, @client_credential_secret),
                       token_credential:  Signet::OAuth1::Credential.new(@token_credential_key, @token_credential_secret),
                       realm:             nil }
    end

    it "should not raise an error if a request body is chunked(as Array)" do
      approved = @server.authenticate_resource_request(
        method:  "POST",
        uri:     "https://photos.example.net/photos",
        body:    ["A chunked body."],
        headers: make_oauth_signature_header
      )
      expect(approved).to eq nil
    end

    it "should not raise an error if a request body is chunked(as StringIO)" do
      chunked_body = StringIO.new
      chunked_body.write "A chunked body."
      chunked_body.rewind
      approved = @server.authenticate_resource_request(
        method:  "POST",
        uri:     "https://photos.example.net/photos",
        body:    chunked_body,
        headers: make_oauth_signature_header
      )
      expect(approved).to eq nil
    end

    it "should raise an error if a request body is of a bogus type" do
      expect(lambda do
        @server.authenticate_resource_request(
          method:  "POST",
          uri:     "https://photos.example.net/photos",
          body:    42,
          headers: make_oauth_signature_header
        )
      end).to raise_error(TypeError)
    end
    it "should use form parameters in signature if request is a POSTed form" do
      req = make_resource_request(
        @client,
        method:  "POST",
        headers: { "Content-Type"=>"application/x-www-form-urlencoded" },
        body:    "c2&a3=2+q"
      )
      expect(@server.authenticate_resource_request(request: req)).to eq @return_hash
    end
    it "should raise an error if signature is x-www-form-encoded " \
       "but does not send form parameters in header" do

      # Make a full request so that we can sign against the form parameters
      # that will be removed.
      req = make_resource_request(
        @client,
        method:  "POST",
        headers: { "Content-Type"=>"application/x-www-form-urlencoded" },
        body:    "c2&a3=2+q"
      )

      req.headers["Authorization"].gsub!(/c2=\"\", a3=\"2%20q\", /, "")

      expect(lambda do
        @server.authenticate_resource_request request: req
      end).to raise_error(Signet::MalformedAuthorizationError,
                          "Request is of type application/x-www-form-urlencoded but " \
                          "Authentication header did not include form values")
    end

    describe "with non-canonical or duplicate form Content-Type headers" do
      let(:no_network_connection) { Faraday.new { |f| f.adapter :test } }
      let(:form_uri) { "http://photos.example.net/photos" }
      let(:form_body) { "c2&a3=2+q" }
      let(:changed_body) { "c2&a3=other" }
      let(:missing_form_values_message) do
        "Request is of type application/x-www-form-urlencoded but " \
          "Authentication header did not include form values"
      end

      def sign_form_request method: "POST", headers: {}, body: form_body
        @client.generate_authenticated_request(
          method:     method,
          uri:        form_uri,
          headers:    headers,
          body:       body,
          connection: no_network_connection
        )
      end

      def sign_post_request headers:, body: form_body
        sign_form_request method: "POST", headers: headers, body: body
      end

      {
        "mixed-case media type"                          => "Application/X-WWW-Form-Urlencoded",
        "space before semicolon parameter"               => "application/x-www-form-urlencoded ; charset=utf-8",
        "leading and trailing spaces"                    => "  application/x-www-form-urlencoded  ",
        "comma-joined duplicate values with form first"  => "application/x-www-form-urlencoded, text/plain",
        "comma-joined duplicate values with form second" => "text/plain, Application/X-WWW-Form-Urlencoded ; charset=utf-8"
      }.each do |label, content_type|
        context "with #{label}" do
          it "accepts an unchanged POST form body round trip" do
            req = sign_post_request headers: { "Content-Type" => content_type }
            expect(@server.authenticate_resource_request(request: req)).to eq @return_hash
          end

          it "rejects a changed POST form body" do
            expect(Net::HTTP).not_to receive(:start)
            req = sign_post_request headers: { "Content-Type" => content_type }
            req.body = changed_body
            expect do
              @server.authenticate_resource_request request: req
            end.to raise_error(Signet::MalformedAuthorizationError, missing_form_values_message)
          end
        end
      end

      context "with duplicate Content-Type header entries" do
        it "accepts an unchanged POST form body when a non-form header follows" do
          req = sign_post_request headers: { "Content-Type" => "application/x-www-form-urlencoded" }
          headers = [
            ["Authorization", req["Authorization"]],
            ["Content-Type", "application/x-www-form-urlencoded"],
            ["Content-Type", "text/plain"]
          ]
          expect(@server.authenticate_resource_request(
                   method:  "POST",
                   uri:     form_uri,
                   headers: headers,
                   body:    form_body
                 )).to eq @return_hash
        end

        it "rejects a changed POST form body when a non-form header follows" do
          expect(Net::HTTP).not_to receive(:start)
          req = sign_post_request headers: { "Content-Type" => "application/x-www-form-urlencoded" }
          headers = [
            ["Authorization", req["Authorization"]],
            ["Content-Type", "application/x-www-form-urlencoded"],
            ["Content-Type", "text/plain"]
          ]
          expect do
            @server.authenticate_resource_request(
              method:  "POST",
              uri:     form_uri,
              headers: headers,
              body:    changed_body
            )
          end.to raise_error(Signet::MalformedAuthorizationError, missing_form_values_message)
        end

        it "rejects a POST signed without form values when duplicate headers include a form type" do
          expect(Net::HTTP).not_to receive(:start)
          req = sign_post_request headers: { "Content-Type" => "text/plain" }
          headers = [
            ["Authorization", req["Authorization"]],
            ["Content-Type", "application/x-www-form-urlencoded"],
            ["Content-Type", "text/plain"]
          ]
          expect do
            @server.authenticate_resource_request(
              method:  "POST",
              uri:     form_uri,
              headers: headers,
              body:    form_body
            )
          end.to raise_error(Signet::MalformedAuthorizationError, missing_form_values_message)
        end

        it "rejects a changed POST form body when a non-canonical form header follows a non-form header" do
          expect(Net::HTTP).not_to receive(:start)
          req = sign_post_request headers: { "Content-Type" => "application/x-www-form-urlencoded" }
          headers = [
            ["Authorization", req["Authorization"]],
            ["Content-Type", "text/plain"],
            ["Content-Type", "Application/X-WWW-Form-Urlencoded ; charset=utf-8"]
          ]
          expect do
            @server.authenticate_resource_request(
              method:  "POST",
              uri:     form_uri,
              headers: headers,
              body:    changed_body
            )
          end.to raise_error(Signet::MalformedAuthorizationError, missing_form_values_message)
        end

        it "rejects a changed POST form body when a Hash has differently-cased Content-Type keys" do
          expect(Net::HTTP).not_to receive(:start)
          req = sign_post_request headers: { "Content-Type" => "application/x-www-form-urlencoded" }
          headers = {
            "Authorization" => req["Authorization"],
            "Content-Type"  => "application/x-www-form-urlencoded",
            "content-type"  => "text/plain"
          }
          expect do
            @server.authenticate_resource_request(
              method:  "POST",
              uri:     form_uri,
              headers: headers,
              body:    changed_body
            )
          end.to raise_error(Signet::MalformedAuthorizationError, missing_form_values_message)
        end
      end

      it "rejects a changed POST form body when the Content-Type header name is lowercase" do
        expect(Net::HTTP).not_to receive(:start)
        req = sign_post_request headers: { "Content-Type" => "application/x-www-form-urlencoded" }
        headers = [
          ["Authorization", req["Authorization"]],
          ["content-type", "application/x-www-form-urlencoded"]
        ]
        expect do
          @server.authenticate_resource_request(
            method:  "POST",
            uri:     form_uri,
            headers: headers,
            body:    changed_body
          )
        end.to raise_error(Signet::MalformedAuthorizationError, missing_form_values_message)
      end

      context "with a Faraday Hash body and non-canonical Content-Type" do
        def sign_hash_post_request content_type
          original_request = no_network_connection.build_request :post do |req|
            req.url form_uri
            req.headers["Content-Type"] = content_type
            req.body = { "size" => "original", "file" => "vacation.jpg" }
          end
          @client.generate_authenticated_request(
            request:    original_request,
            connection: no_network_connection
          )
        end

        it "accepts an unchanged serialized Hash body round trip" do
          req = sign_hash_post_request "Application/X-WWW-Form-Urlencoded ; charset=utf-8"
          expect(@server.authenticate_resource_request(request: req)).to eq @return_hash
        end

        it "rejects a changed body after signing a Hash body" do
          expect(Net::HTTP).not_to receive(:start)
          req = sign_hash_post_request "Application/X-WWW-Form-Urlencoded ; charset=utf-8"
          req.body = "size=thumbnail&file=vacation.jpg"
          expect do
            @server.authenticate_resource_request request: req
          end.to raise_error(Signet::MalformedAuthorizationError, missing_form_values_message)
        end
      end

      it "rejects a POST with a non-canonical form Content-Type when the header omits form values" do
        expect(Net::HTTP).not_to receive(:start)
        req = sign_post_request headers: {}
        req.headers["Content-Type"] = "Application/X-WWW-Form-Urlencoded"
        expect do
          @server.authenticate_resource_request request: req
        end.to raise_error(Signet::MalformedAuthorizationError, missing_form_values_message)
      end

      it "accepts a POST with a non-form Content-Type without requiring body parameters in Authorization" do
        req = sign_post_request headers: { "Content-Type" => "application/json" }, body: '{"size":"original"}'
        expect(@server.authenticate_resource_request(request: req)).to eq @return_hash
      end

      context "with PUT form requests" do
        it "accepts an unchanged PUT form body round trip" do
          req = sign_form_request(
            method:  "PUT",
            headers: { "Content-Type" => "application/x-www-form-urlencoded" }
          )
          expect(@server.authenticate_resource_request(request: req)).to eq @return_hash
        end

        it "accepts an unchanged PUT form body round trip with a non-canonical Content-Type" do
          req = sign_form_request(
            method:  "PUT",
            headers: { "Content-Type" => "Application/X-WWW-Form-Urlencoded ; charset=utf-8" }
          )
          expect(@server.authenticate_resource_request(request: req)).to eq @return_hash
        end

        it "rejects a PUT form request with a swapped body" do
          expect(Net::HTTP).not_to receive(:start)
          req = sign_form_request(
            method:  "PUT",
            headers: { "Content-Type" => "application/x-www-form-urlencoded" }
          )
          req.body = changed_body
          expect do
            @server.authenticate_resource_request request: req
          end.to raise_error(Signet::MalformedAuthorizationError, missing_form_values_message)
        end

        it "rejects a PUT form request with a non-canonical Content-Type and swapped body" do
          expect(Net::HTTP).not_to receive(:start)
          req = sign_form_request(
            method:  "PUT",
            headers: { "Content-Type" => "Application/X-WWW-Form-Urlencoded ; charset=utf-8" }
          )
          req.body = changed_body
          expect do
            @server.authenticate_resource_request request: req
          end.to raise_error(Signet::MalformedAuthorizationError, missing_form_values_message)
        end

        it "rejects a PUT form request whose Authorization header carries no form values" do
          expect(Net::HTTP).not_to receive(:start)
          # Signing without a form Content-Type produces the header shape sent by
          # signet 0.22.4 and older clients for PUT requests.
          req = sign_form_request method: "PUT", headers: {}
          req.headers["Content-Type"] = "application/x-www-form-urlencoded"
          expect do
            @server.authenticate_resource_request request: req
          end.to raise_error(Signet::MalformedAuthorizationError, missing_form_values_message)
        end
      end
    end

    it "should call a user-supplied Proc to validate a nonce/timestamp pair" do
      nonce_callback = double "nonce"
      expect(nonce_callback).to receive(:call).once.with(
        an_instance_of(String), an_instance_of(String)
      ).and_return(true)

      @server.nonce_timestamp = nonce_callback
      @server.authenticate_resource_request(
        request: make_resource_request(@client)
      )
    end

    it "should call a user-supplied Proc to fetch the client credential" do
      client_cred =  Signet::OAuth1::Credential.new(@client_credential_key,
                                                    @client_credential_secret)
      key_callback = double "client_cred"
      expect(key_callback).to receive(:call).at_least(:once).with(
        @client_credential_key
      ).and_return(client_cred)

      @server.client_credential = key_callback
      @server.authenticate_resource_request(
        request: make_resource_request(@client)
      )
    end

    it "should call a user-supplied Proc to fetch the token credential" do
      token_cred = Signet::OAuth1::Credential.new(@token_credential_key,
                                                  @token_credential_secret)
      key_callback = double "token_cred"
      expect(key_callback).to receive(:call).at_least(:once).with(
        @token_credential_key
      ).and_return(token_cred)

      @server.token_credential = key_callback
      @server.authenticate_resource_request(
        request: make_resource_request(@client)
      )
    end

    it "should return a Hash for a valid request" do
      expect(@server.authenticate_resource_request(
               request: make_resource_request(@client)
             )).to eq @return_hash
    end
    it "should return nil for a unauthenticated request" do
      bad_request = make_resource_request @client
      bad_request.headers["Authorization"].gsub!(/oauth_signature=\".+\"/,
                                                 "oauth_signature=\"foobar\"")
      expect(@server.authenticate_resource_request(request: bad_request)).to eq nil
    end
    it "should return nil from #request_realm if no realm is provided" do
      req = make_resource_request @client
      expect(@server.request_realm(
               request: req
             )).to eq nil
    end

    describe "with a Realm provided" do
      before do
        @realm = "Photos"
        @return_hash[:realm] = @realm
      end
      it "should return the realm from #request_realm" do
        req = make_resource_request(@client, {}, @realm)
        expect(@server.request_realm(
                 request: req
               )).to eq @realm
      end
      it "should return a hash containing the realm with a valid request" do
        req = make_resource_request(@client, {}, @realm)
        expect(@server.authenticate_resource_request(
                 request: req
               )).to eq @return_hash
      end
    end
  end


  describe "expecting a two-legged request for a protected resource" do
    before do
      @client = Signet::OAuth1::Client.new(
        client_credential_key:    @client_credential_key,
        client_credential_secret: @client_credential_secret,
        two_legged:               true
      )

      @return_hash = { client_credential: Signet::OAuth1::Credential.new(@client_credential_key, @client_credential_secret),
                       token_credential:  nil,
                       realm:             nil }
    end
    it "should not raise an error if a request body is chunked(as Array)" do
      approved = @server.authenticate_resource_request(
        method:     "POST",
        uri:        "https://photos.example.net/photos",
        body:       ["A chunked body."],
        headers:    make_oauth_signature_header,
        two_legged: true
      )
      expect(approved).to eq nil
    end

    it "should not raise an error if a request body is chunked(as StringIO)" do
      chunked_body = StringIO.new
      chunked_body.write "A chunked body."
      chunked_body.rewind
      approved = @server.authenticate_resource_request(
        method:     "POST",
        uri:        "https://photos.example.net/photos",
        body:       chunked_body,
        headers:    make_oauth_signature_header,
        two_legged: true
      )
      expect(approved).to eq nil
    end

    it "should raise an error if a request body is of a bogus type" do
      expect(lambda do
        @server.authenticate_resource_request(
          method:     "POST",
          uri:        "https://photos.example.net/photos",
          body:       42,
          headers:    make_oauth_signature_header,
          two_legged: true
        )
      end).to raise_error(TypeError)
    end
    it "should use form parameters in signature if request is a POSTed form" do
      req = make_resource_request(
        @client,
        method:  "POST",
        headers: { "Content-Type"=>"application/x-www-form-urlencoded" },
        body:    "c2&a3=2+q"
      )
      expect(@server.authenticate_resource_request(
               request: req, two_legged: true
             )).to eq @return_hash
    end
    it "should raise an error if signature is x-www-form-encoded " \
       "but does not send form parameters in header" do

      # Make a full request so that we can sign against the form parameters
      # that will be removed.
      req = make_resource_request(
        @client,
        method:  "POST",
        headers: { "Content-Type"=>"application/x-www-form-urlencoded" },
        body:    "c2&a3=2+q"
      )

      req.headers["Authorization"].gsub!(/c2=\"\", a3=\"2%20q\", /, "")

      expect(lambda do
        @server.authenticate_resource_request request: req, two_legged: true
      end).to raise_error(Signet::MalformedAuthorizationError,
                          "Request is of type application/x-www-form-urlencoded but " \
                          "Authentication header did not include form values")
    end

    it "should call a user-supplied Proc to validate a nonce/timestamp pair" do
      nonce_callback = double "nonce"
      expect(nonce_callback).to receive(:call).once.with(
        an_instance_of(String), an_instance_of(String)
      ).and_return(true)

      @server.nonce_timestamp = nonce_callback
      @server.authenticate_resource_request(
        request: make_resource_request(@client), two_legged: true
      )
    end

    it "should call a user-supplied Proc to fetch the client credential" do
      client_cred = Signet::OAuth1::Credential.new(@client_credential_key,
                                                   @client_credential_secret)
      key_callback = double "client_cred"
      expect(key_callback).to receive(:call).at_least(:once).with(
        @client_credential_key
      ).and_return(client_cred)

      @server.client_credential = key_callback
      @server.authenticate_resource_request(
        request: make_resource_request(@client), two_legged: true
      )
    end

    it "should return a informational hash for a valid request" do
      expect(@server.authenticate_resource_request(
               request: make_resource_request(@client), two_legged: true
             )).to eq @return_hash
    end
    it "should return false for a unauthenticated request" do
      bad_request = make_resource_request @client
      bad_request.headers["Authorization"].gsub!(/oauth_signature=\".+\"/,
                                                 "oauth_signature=\"foobar\"")
      expect(@server.authenticate_resource_request(request: bad_request)).to eq nil
    end
    it "should return nil from #request_realm if no realm is provided" do
      req = make_resource_request @client
      expect(@server.request_realm(
               request: req
             )).to eq nil
    end
    describe "with a Realm provided" do
      before do
        @realm = "Photos"
        @return_hash[:realm] = @realm
      end
      it "should return the realm from #request_realm" do
        req = make_resource_request(@client, {}, @realm)
        expect(@server.request_realm(
                 request: req, two_legged: true
               )).to eq @realm
      end

      it "should return a hash containing the realm with a valid request" do
        req = make_resource_request(@client, {}, @realm)
        expect(@server.authenticate_resource_request(
                 request: req, two_legged: true
               )).to eq @return_hash
      end
    end
  end
end

describe Signet::OAuth1::Server, "signature method allowlist" do
  before :context do
    @rsa_key = OpenSSL::PKey::RSA.generate 2048
    @other_rsa_key = OpenSSL::PKey::RSA.generate 2048
    @ec_public_pem = OpenSSL::PKey::EC.generate("prime256v1").public_to_pem
    @encrypted_rsa_pem = @rsa_key.to_pem OpenSSL::Cipher.new("AES-256-CBC"), "passphrase"
  end

  let(:client_key) { "dpf43f3p2l4k3l03" }
  let(:client_secret) { "kd94hf93k423kf44" }
  let(:temp_key) { "hh5s93j4hdidpola" }
  let(:temp_secret) { "hdhd0244k9j7ao03" }
  let(:token_key) { "nnch734d00sl2jdk" }
  let(:token_secret) { "pfkkdhi9sl3r4s00" }
  let(:verifier) { "hfdp7dh39dks9884" }
  let(:rsa_private_pem) { @rsa_key.to_pem }
  let(:rsa_public_pem) { @rsa_key.public_key.to_pem }
  let(:other_rsa_private_pem) { @other_rsa_key.to_pem }

  def build_server secret: client_secret, **options
    Signet::OAuth1::Server.new(
      {
        client_credential:    ->(_k) { Signet::OAuth1::Credential.new client_key, secret },
        temporary_credential: ->(_k) { Signet::OAuth1::Credential.new temp_key, temp_secret },
        token_credential:     ->(_k) { Signet::OAuth1::Credential.new token_key, token_secret },
        nonce_timestamp:      ->(n, t) { !(n.nil? && t.nil?) },
        verifier:             ->(v) { v == verifier }
      }.merge(options)
    )
  end

  def build_client secret: client_secret, two_legged: false
    options = {
      client_credential_key:       client_key,
      client_credential_secret:    secret,
      temporary_credential_key:    temp_key,
      temporary_credential_secret: temp_secret,
      temporary_credential_uri:    "http://photos.example.net/initiate",
      token_credential_uri:        "http://photos.example.net/token",
      two_legged:                  two_legged
    }
    unless two_legged
      options[:token_credential_key] = token_key
      options[:token_credential_secret] = token_secret
    end
    Signet::OAuth1::Client.new options
  end

  def build_request flow, signature_method:, secret: client_secret
    client = build_client secret: secret, two_legged: (flow == :two_legged_resource)
    case flow
    when :temporary
      client.generate_temporary_credential_request signature_method: signature_method
    when :token
      client.generate_token_credential_request verifier: verifier, signature_method: signature_method
    when :resource, :two_legged_resource
      client.generate_authenticated_request(
        method:           "GET",
        uri:              "http://photos.example.net/photos",
        signature_method: signature_method
      )
    end
  end

  def authenticate server, flow, request
    case flow
    when :temporary
      server.authenticate_temporary_credential_request request: request
    when :token
      server.authenticate_token_credential_request request: request
    when :resource
      server.authenticate_resource_request request: request
    when :two_legged_resource
      server.authenticate_resource_request request: request, two_legged: true
    end
  end

  def rewrite_auth_params request, &block
    pairs = Signet::OAuth1.parse_authorization_header request.headers["Authorization"]
    updated = block.call pairs
    request.headers["Authorization"] = Signet::OAuth1.generate_authorization_header updated
    request
  end

  describe "configuration" do
    it "defaults to a frozen array containing only HMAC-SHA1" do
      server = Signet::OAuth1::Server.new
      expect(server.allowed_signature_methods).to eq ["HMAC-SHA1"]
      expect(server.allowed_signature_methods).to be_frozen
    end

    it "accepts supported methods, accepts Sets, deduplicates, and isolates caller mutations" do
      input = [+"HMAC-SHA1", "HMAC-SHA1", "PLAINTEXT"]
      server = Signet::OAuth1::Server.new allowed_signature_methods: input
      input << "RSA-SHA1"
      input.first.replace "PLAINTEXT"

      expect(server.allowed_signature_methods).to eq ["HMAC-SHA1", "PLAINTEXT"]
      expect(server.allowed_signature_methods).to be_frozen
      expect(server.allowed_signature_methods.all?(&:frozen?)).to be true

      server.allowed_signature_methods = Set["RSA-SHA1"]
      expect(server.allowed_signature_methods).to eq ["RSA-SHA1"]
    end

    [
      nil,
      [],
      "HMAC-SHA1",
      { "HMAC-SHA1" => true },
      123,
      [:HMAC_SHA1],
      [nil],
      [123],
      [""],
      ["hmac-sha1"],
      [" HMAC-SHA1 "],
      ["HMAC-SHA256"],
      ["HMAC-SHA1", "RSA-SHA1"],
      ["PLAINTEXT", "RSA-SHA1"],
      ["HMAC-SHA1", "PLAINTEXT", "RSA-SHA1"]
    ].each do |invalid_methods|
      it "rejects #{invalid_methods.inspect} in initialize and setter" do
        expect do
          Signet::OAuth1::Server.new allowed_signature_methods: invalid_methods
        end.to raise_error(ArgumentError)

        server = Signet::OAuth1::Server.new
        expect do
          server.allowed_signature_methods = invalid_methods
        end.to raise_error(ArgumentError)
        expect(server.allowed_signature_methods).to eq ["HMAC-SHA1"]
      end
    end
  end

  shared_examples "enforces allowed signature methods" do |flow, expected_failure|
    let(:expected_success) do
      case flow
      when :temporary
        "oob"
      when :token
        {
          client_credential:    Signet::OAuth1::Credential.new(client_key, client_secret),
          temporary_credential: Signet::OAuth1::Credential.new(temp_key, temp_secret),
          realm:                nil
        }
      when :resource
        {
          client_credential: Signet::OAuth1::Credential.new(client_key, client_secret),
          token_credential:  Signet::OAuth1::Credential.new(token_key, token_secret),
          realm:             nil
        }
      when :two_legged_resource
        {
          client_credential: Signet::OAuth1::Credential.new(client_key, client_secret),
          token_credential:  nil,
          realm:             nil
        }
      end
    end

    def attach_strict_callbacks server
      [:client_credential, :temporary_credential, :token_credential,
       :nonce_timestamp, :verifier].each do |name|
        callback = double name.to_s
        expect(callback).not_to receive(:call)
        server.public_send "#{name}=", callback
      end
    end

    context "with default allowlist" do
      let(:server) { build_server }

      it "accepts a valid HMAC-SHA1 request" do
        req = build_request flow, signature_method: "HMAC-SHA1"
        expect(authenticate(server, flow, req)).to eq expected_success
      end

      it "rejects a valid PLAINTEXT request without calling lookup or nonce callbacks" do
        attach_strict_callbacks server
        req = build_request flow, signature_method: "PLAINTEXT"
        expect do
          authenticate server, flow, req
        end.to raise_error(NotImplementedError, "Unsupported signature method: PLAINTEXT")
      end

      it "rejects a valid RSA-SHA1 request without calling lookup or nonce callbacks" do
        rsa_server = build_server secret: rsa_public_pem
        attach_strict_callbacks rsa_server
        req = build_request flow, signature_method: "RSA-SHA1", secret: rsa_private_pem
        expect do
          authenticate rsa_server, flow, req
        end.to raise_error(NotImplementedError, "Unsupported signature method: RSA-SHA1")
      end

      it "rejects missing, blank, lowercase, whitespace-padded, and unknown methods" do
        missing_req = rewrite_auth_params(build_request(flow, signature_method: "HMAC-SHA1")) do |pairs|
          pairs.reject { |k, _v| k == "oauth_signature_method" }
        end
        expect do
          authenticate server, flow, missing_req
        end.to raise_error(NotImplementedError, "Unsupported signature method: ")

        ["", "hmac-sha1", " HMAC-SHA1 ", "HMAC-SHA1\n", "HMAC-SHA256"].each do |bad_method|
          req = rewrite_auth_params(build_request(flow, signature_method: "HMAC-SHA1")) do |pairs|
            pairs.map { |k, v| k == "oauth_signature_method" ? [k, bad_method] : [k, v] }
          end
          expect do
            authenticate server, flow, req
          end.to raise_error(NotImplementedError, "Unsupported signature method: #{bad_method}")
        end
      end

      it "rejects non-String oauth_signature_method values" do
        [nil, 123, :HMAC_SHA1, ["HMAC-SHA1"]].each do |bad_method|
          req = build_request flow, signature_method: "HMAC-SHA1"
          allow(server).to receive(:verify_auth_header_components).and_return(
            "oauth_signature_method" => bad_method
          )
          expect do
            authenticate server, flow, req
          end.to raise_error(NotImplementedError)
        end
      end

      it "rejects duplicate oauth_signature_method parameters without invoking callbacks" do
        [
          'oauth_signature_method="PLAINTEXT"',
          'oauth_signature_method="HMAC-SHA1"',
          'OAUTH_SIGNATURE_METHOD="PLAINTEXT"',
          'oauth%5Fsignature%5Fmethod="PLAINTEXT"'
        ].each do |extra_param|
          fresh_server = build_server
          attach_strict_callbacks fresh_server
          req = build_request flow, signature_method: "HMAC-SHA1"
          req.headers["Authorization"] = "#{req.headers['Authorization']}, #{extra_param}"
          expect do
            authenticate fresh_server, flow, req
          end.to raise_error(Signet::MalformedAuthorizationError, /Duplicate oauth_signature_method/)
        end
      end

      it "rejects duplicate oauth_signature_method when disallowed appears first" do
        req = build_request flow, signature_method: "HMAC-SHA1"
        req.headers["Authorization"] = req.headers["Authorization"].sub(
          "OAuth ", 'OAuth oauth_signature_method="PLAINTEXT", '
        )
        expect do
          authenticate server, flow, req
        end.to raise_error(Signet::MalformedAuthorizationError, /Duplicate oauth_signature_method/)
      end

      it "returns #{expected_failure.inspect} when oauth_signature is missing" do
        req = rewrite_auth_params(build_request(flow, signature_method: "HMAC-SHA1")) do |pairs|
          pairs.reject { |k, _v| k == "oauth_signature" }
        end
        expect(authenticate(server, flow, req)).to eq expected_failure
      end
    end

    context "with PLAINTEXT explicitly allowed" do
      it "accepts PLAINTEXT and rejects HMAC-SHA1 and RSA-SHA1 when only PLAINTEXT is allowed" do
        server = build_server allowed_signature_methods: ["PLAINTEXT"]
        expect(authenticate(server, flow, build_request(flow, signature_method: "PLAINTEXT"))).to eq expected_success
        expect do
          authenticate server, flow, build_request(flow, signature_method: "HMAC-SHA1")
        end.to raise_error(NotImplementedError, "Unsupported signature method: HMAC-SHA1")
        expect do
          authenticate server, flow, build_request(flow, signature_method: "RSA-SHA1", secret: rsa_private_pem)
        end.to raise_error(NotImplementedError, "Unsupported signature method: RSA-SHA1")
      end

      it "accepts both HMAC-SHA1 and PLAINTEXT when both are allowed" do
        server = build_server allowed_signature_methods: ["HMAC-SHA1", "PLAINTEXT"]
        expect(authenticate(server, flow, build_request(flow, signature_method: "HMAC-SHA1"))).to eq expected_success
        expect(authenticate(server, flow, build_request(flow, signature_method: "PLAINTEXT"))).to eq expected_success
      end
    end

    context "with RSA-SHA1 explicitly allowed" do
      let(:rsa_server) { build_server secret: rsa_public_pem, allowed_signature_methods: ["RSA-SHA1"] }

      it "accepts a valid RSA-SHA1 request verified with the stored public key PEM" do
        req = build_request flow, signature_method: "RSA-SHA1", secret: rsa_private_pem
        result = authenticate rsa_server, flow, req
        if flow == :temporary
          expect(result).to eq "oob"
        else
          expect(result[:client_credential]).to eq Signet::OAuth1::Credential.new(client_key, rsa_public_pem)
        end
      end

      it "accepts a valid RSA-SHA1 request when the server stores the private key PEM" do
        priv_server = build_server secret: rsa_private_pem, allowed_signature_methods: ["RSA-SHA1"]
        req = build_request flow, signature_method: "RSA-SHA1", secret: rsa_private_pem
        expect(authenticate(priv_server, flow, req)).to be_truthy
      end

      it "rejects HMAC-SHA1 and PLAINTEXT requests keyed with the RSA public key PEM" do
        ["HMAC-SHA1", "PLAINTEXT"].each do |forged_method|
          req = build_request flow, signature_method: forged_method, secret: rsa_public_pem
          expect do
            authenticate rsa_server, flow, req
          end.to raise_error(NotImplementedError, "Unsupported signature method: #{forged_method}")
        end
      end

      it "rejects an RSA-SHA1 request signed with a different private key" do
        req = build_request flow, signature_method: "RSA-SHA1", secret: other_rsa_private_pem
        expect(authenticate(rsa_server, flow, req)).to eq expected_failure
      end

      it "rejects invalid base64, newline-padded, or missing RSA-SHA1 signatures" do
        ["not-valid-base64!", "", nil].each do |bad_sig|
          req = rewrite_auth_params(build_request(flow, signature_method: "RSA-SHA1", secret: rsa_private_pem)) do |pairs|
            if bad_sig.nil?
              pairs.reject { |k, _v| k == "oauth_signature" }
            else
              pairs.map { |k, v| k == "oauth_signature" ? [k, bad_sig] : [k, v] }
            end
          end
          expect(authenticate(rsa_server, flow, req)).to eq expected_failure
        end

        padded_req = rewrite_auth_params(
          build_request(flow, signature_method: "RSA-SHA1", secret: rsa_private_pem)
        ) do |pairs|
          pairs.map { |k, v| k == "oauth_signature" ? [k, "#{v}\n"] : [k, v] }
        end
        expect(authenticate(rsa_server, flow, padded_req)).to eq expected_failure

        wrapped_req = rewrite_auth_params(
          build_request(flow, signature_method: "RSA-SHA1", secret: rsa_private_pem)
        ) do |pairs|
          pairs.map { |k, v| k == "oauth_signature" ? [k, v.scan(/.{1,60}/).join("\n")] : [k, v] }
        end
        expect(authenticate(rsa_server, flow, wrapped_req)).to eq expected_failure
      end

      it "rejects an RSA-SHA1 request when a signed request parameter is tampered" do
        req = rewrite_auth_params(
          build_request(flow, signature_method: "RSA-SHA1", secret: rsa_private_pem)
        ) do |pairs|
          pairs.map { |k, v| k == "oauth_nonce" ? [k, "#{v}tampered"] : [k, v] }
        end
        expect(authenticate(rsa_server, flow, req)).to eq expected_failure
      end

      it "fails closed for malformed, empty, non-RSA, or encrypted stored keys" do
        ["", "not a key", "foo\0bar", @ec_public_pem, @encrypted_rsa_pem].each do |bad_key|
          bad_server = build_server secret: bad_key, allowed_signature_methods: ["RSA-SHA1"]
          req = build_request flow, signature_method: "RSA-SHA1", secret: rsa_private_pem
          expect(authenticate(bad_server, flow, req)).to eq expected_failure
        end
      end
    end
  end

  [
    [:temporary, false],
    [:token, nil],
    [:resource, nil],
    [:two_legged_resource, nil]
  ].each do |flow, expected_failure|
    describe "for #{flow} requests" do
      include_examples "enforces allowed signature methods", flow, expected_failure
    end
  end
end
