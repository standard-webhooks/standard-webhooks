using StandardWebhooks.Exceptions;
using System;
using System.Net;
using System.Security.Cryptography;
using System.Text;

namespace StandardWebhooks
{
    public sealed class Webhook
    {

        internal static readonly UTF8Encoding SafeUTF8Encoding = new UTF8Encoding(false, true);
        internal const string UNBRANDED_ID_HEADER_KEY = "webhook-id";
        internal const string UNBRANDED_SIGNATURE_HEADER_KEY = "webhook-signature";
        internal const string UNBRANDED_TIMESTAMP_HEADER_KEY = "webhook-timestamp";

        private const int TOLERANCE_IN_SECONDS = 60 * 5;
        private static string prefix = "whsec_";
        private byte[] key;
        public Webhook(string key)
        {
            if (key.StartsWith(prefix))
            {
                key = key.Substring(prefix.Length);
            }

            this.key = Convert.FromBase64String(key);

            if (this.key == null || this.key.Length == 0)
            {
                throw new EmptyWebhookSecretException("Missing webhook secret");
            }
        }

        public Webhook(byte[] key)
        {
            this.key = key;
        }

        public void Verify(string payload, WebHeaderCollection headers)
        {
            Verify(payload.AsSpan(), headers.Get);
        }

#nullable enable annotations
        /// <summary>
        /// Verifies a webhook payload. The payload isn't copied, and this allocates a small, fixed amount regardless
        /// of the payload size (plus whatever <paramref name="headersProvider"/> allocates).
        /// </summary>
        /// <param name="payload">The raw webhook payload.</param>
        /// <param name="headersProvider">
        /// Returns the value of the named request header, or null if it's missing. It's called with
        /// <c>webhook-id</c>, <c>webhook-timestamp</c> and <c>webhook-signature</c>, so e.g. <c>headers.Get</c> can
        /// be passed.
        /// </param>
        /// <exception cref="WebhookVerificationException">The webhook couldn't be verified.</exception>
        public void Verify(ReadOnlySpan<char> payload, Func<string?, string?> headersProvider)
#nullable restore
        {
            if (headersProvider == null)
            {
                throw new ArgumentNullException(nameof(headersProvider));
            }

            string msgId = headersProvider(UNBRANDED_ID_HEADER_KEY);
            string msgSignature = headersProvider(UNBRANDED_SIGNATURE_HEADER_KEY);
            string msgTimestamp = headersProvider(UNBRANDED_TIMESTAMP_HEADER_KEY);
            if (String.IsNullOrEmpty(msgId) || String.IsNullOrEmpty(msgSignature) || String.IsNullOrEmpty(msgTimestamp))
            {
                throw new WebhookVerificationException("Missing Required Headers");
            }

            var timestamp = Webhook.VerifyTimestamp(msgTimestamp);

            var expectedSignature = this.Sign(msgId.AsSpan(), timestamp, payload).AsSpan();

            // The header is a space separated list of signatures.
            var remaining = msgSignature.AsSpan();
            while (true)
            {
                var separator = remaining.IndexOf(' ');
                var versionedSignature = separator < 0 ? remaining : remaining.Slice(0, separator);
                if (Utils.SecureCompare(expectedSignature, versionedSignature))
                {
                    return;
                }
                if (separator < 0)
                {
                    break;
                }
                remaining = remaining.Slice(separator + 1);
            }
            throw new WebhookVerificationException("No matching signature found");
        }

        internal static DateTimeOffset VerifyTimestamp(string timestampHeader)
        {
            DateTimeOffset timestamp;
            var now = DateTimeOffset.UtcNow;
            try
            {
                var timestampInt = long.Parse(timestampHeader);
                timestamp = DateTimeOffset.FromUnixTimeSeconds(timestampInt);
            }
            catch
            {
                throw new WebhookVerificationException("Invalid Signature Headers");
            }

            if (timestamp < (now.AddSeconds(-1 * TOLERANCE_IN_SECONDS)))
            {
                throw new WebhookVerificationException("Message timestamp too old");
            }
            if (timestamp > (now.AddSeconds(TOLERANCE_IN_SECONDS)))
            {
                throw new WebhookVerificationException("Message timestamp too new");
            }
            return timestamp;
        }

        public string Sign(string msgId, DateTimeOffset timestamp, string payload)
        {
            return Sign(msgId.AsSpan(), timestamp, payload.AsSpan());
        }

        /// <summary>
        /// Signs a webhook, returning the value for the <c>webhook-signature</c> header. The payload isn't copied,
        /// and this allocates a small, fixed amount regardless of the payload size.
        /// </summary>
        /// <param name="msgId">The webhook's message ID.</param>
        /// <param name="timestamp">The webhook's timestamp.</param>
        /// <param name="payload">The webhook's payload.</param>
        /// <exception cref="EncoderFallbackException">The message ID or the payload contains invalid surrogates.</exception>
        public string Sign(ReadOnlySpan<char> msgId, DateTimeOffset timestamp, ReadOnlySpan<char> payload)
        {
            using (var hmac = new HMACSHA256(this.key))
            {
                // Hash "{msgId}.{timestamp}.{payload}" a chunk at a time, so the payload is never copied in full. The
                // strict encoder throws on invalid surrogates, and carries a surrogate pair that's split between
                // chunks over to the next one.
                var encoder = SafeUTF8Encoding.GetEncoder();
                var chars = new char[256];
                var bytes = new byte[SafeUTF8Encoding.GetMaxByteCount(chars.Length)];

                // Encoding each part separately is equivalent to encoding the joined string, since a surrogate pair
                // can't straddle a '.'.
                void Append(ReadOnlySpan<char> text)
                {
                    while (!text.IsEmpty)
                    {
                        var length = Math.Min(text.Length, chars.Length);
                        text.Slice(0, length).CopyTo(chars);
                        text = text.Slice(length);
                        var byteCount = encoder.GetBytes(chars, 0, length, bytes, 0, flush: text.IsEmpty);
                        hmac.TransformBlock(bytes, 0, byteCount, null, 0);
                    }
                }

                Append(msgId);
                Append(".".AsSpan());
                Append(timestamp.ToUnixTimeSeconds().ToString().AsSpan());
                Append(".".AsSpan());
                Append(payload);
                hmac.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
                return $"v1,{Convert.ToBase64String(hmac.Hash)}";
            }
        }

        /// <summary>
        /// Calculates the response to an endpoint verification challenge.
        /// </summary>
        /// <param name="challenge">The value of the webhook-challenge request header.</param>
        /// <returns>The value for the webhook-challenge-response response header.</returns>
        public string EndpointVerificationResponse(string challenge)
        {
            var signature = Convert.ToBase64String(EndpointVerificationSignature(this.key, challenge));
            return $"v1,{signature}";
        }

        internal static byte[] EndpointVerificationSignature(byte[] endpointKey, string challenge)
        {
            byte[] verificationKey;
            using (var hmac = new HMACSHA256(endpointKey))
            {
                verificationKey = hmac.ComputeHash(SafeUTF8Encoding.GetBytes("wev-v1"));
            }
            using (var hmac = new HMACSHA256(verificationKey))
            {
                return hmac.ComputeHash(SafeUTF8Encoding.GetBytes(challenge));
            }
        }

        /// <summary>
        /// Verifies the response to an endpoint verification challenge.
        /// </summary>
        /// <param name="challenge">The challenge sent in the webhook-challenge request header.</param>
        /// <param name="header">The value of the webhook-challenge-response response header.</param>
        public void VerifyEndpointVerificationResponse(string challenge, string header)
        {
            if (String.IsNullOrEmpty(challenge) || String.IsNullOrEmpty(header))
            {
                throw new WebhookVerificationException("Missing challenge response");
            }

            var expectedSignature = this.EndpointVerificationResponse(challenge);

            if (!Utils.SecureCompare(expectedSignature, header))
            {
                throw new WebhookVerificationException("No matching signature found");
            }
        }
    }
}
