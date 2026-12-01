using Xunit;

using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

using StandardWebhooks.Exceptions;

namespace StandardWebhooks.Tests
{
    public class WebhookSpanTests
    {
        private const string SECRET = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";
        private const string MSG_ID = "msg_p5jXN8AQM9LWM0D4loKWxJek";
        private const string PAYLOAD = "{\"test\": 2432232314}";
        private const int TOLERANCE_IN_SECONDS = 5 * 60;

        private static Func<string, string> Headers(string id, string timestamp, string signature)
        {
            var headers = new Dictionary<string, string>();
            if (id != null) headers["webhook-id"] = id;
            if (timestamp != null) headers["webhook-timestamp"] = timestamp;
            if (signature != null) headers["webhook-signature"] = signature;
            return name => headers.TryGetValue(name, out var value) ? value : null;
        }

        private static Func<string, string> SignedHeaders(Webhook wh, DateTimeOffset timestamp, string payload)
        {
            return Headers(MSG_ID, timestamp.ToUnixTimeSeconds().ToString(), wh.Sign(MSG_ID.AsSpan(), timestamp, payload.AsSpan()));
        }

        private static string ExpectedSignature(string msgId, DateTimeOffset timestamp, string payload)
        {
            using (var hmac = new HMACSHA256(Convert.FromBase64String(SECRET.Substring("whsec_".Length))))
            {
                var content = Encoding.UTF8.GetBytes($"{msgId}.{timestamp.ToUnixTimeSeconds()}.{payload}");
                return "v1," + Convert.ToBase64String(hmac.ComputeHash(content));
            }
        }

        [Fact]
        public void SpanSignMatchesKnownSignature()
        {
            var wh = new Webhook(SECRET);
            var timestamp = DateTimeOffset.FromUnixTimeSeconds(1614265330);
            var expected = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=";

            Assert.Equal(expected, wh.Sign(MSG_ID.AsSpan(), timestamp, PAYLOAD.AsSpan()));
            Assert.Equal(expected, wh.Sign(MSG_ID, timestamp, PAYLOAD));
        }

        [Fact]
        public void SpanSignMatchesStringSignForUnicode()
        {
            var wh = new Webhook(SECRET);
            var timestamp = DateTimeOffset.FromUnixTimeSeconds(1614265330);
            var payload = "{\"emoji\": \"😀\", \"text\": \"héllo wörld\"}";

            Assert.Equal(ExpectedSignature(MSG_ID, timestamp, payload), wh.Sign(MSG_ID.AsSpan(), timestamp, payload.AsSpan()));
            Assert.Equal(ExpectedSignature(MSG_ID, timestamp, payload), wh.Sign(MSG_ID, timestamp, payload));
        }

        [Fact]
        public void SpanSignThrowsOnInvalidSurrogate()
        {
            var wh = new Webhook(SECRET);
            var timestamp = DateTimeOffset.UtcNow;

            Assert.Throws<EncoderFallbackException>(() => wh.Sign(MSG_ID.AsSpan(), timestamp, "abc\ud800".AsSpan()));
            Assert.Throws<EncoderFallbackException>(() => wh.Sign("msg\udc00".AsSpan(), timestamp, PAYLOAD.AsSpan()));
            Assert.Throws<EncoderFallbackException>(() => wh.Sign(MSG_ID, timestamp, "\udc00abc"));
        }

        [Fact]
        public void SpanVerifyValidSignature()
        {
            var wh = new Webhook(SECRET);
            var timestamp = DateTimeOffset.UtcNow;

            wh.Verify(PAYLOAD.AsSpan(), SignedHeaders(wh, timestamp, PAYLOAD));
        }

        [Fact]
        public void SpanVerifyAcceptsWebHeaderCollectionGet()
        {
            var testPayload = new TestPayload(DateTimeOffset.UtcNow);
            var wh = new Webhook(testPayload.secret);

            wh.Verify(testPayload.payload.AsSpan(), testPayload.headers.Get);
        }

        [Fact]
        public void SpanVerifyInvalidSignatureThrows()
        {
            var wh = new Webhook(SECRET);
            var timestamp = DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString();

            Assert.Throws<WebhookVerificationException>(() =>
                wh.Verify(PAYLOAD.AsSpan(), Headers(MSG_ID, timestamp, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLawdd")));
        }

        [Fact]
        public void SpanVerifyWrongPayloadThrows()
        {
            var wh = new Webhook(SECRET);
            var headers = SignedHeaders(wh, DateTimeOffset.UtcNow, PAYLOAD);

            Assert.Throws<WebhookVerificationException>(() => wh.Verify((PAYLOAD + " ").AsSpan(), headers));
        }

        [Fact]
        public void SpanVerifyMultipleSignatures()
        {
            var wh = new Webhook(SECRET);
            var timestamp = DateTimeOffset.UtcNow;
            var valid = wh.Sign(MSG_ID, timestamp, PAYLOAD);
            var ts = timestamp.ToUnixTimeSeconds().ToString();

            var cases = new[]
            {
                $"v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc= v2,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc= {valid} v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc=",
                $"{valid} v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc=",
                $"v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc= {valid}",
                $"invalid {valid}",
                $"v1, v1,,, {valid}",
                $"  {valid}  ",
            };
            foreach (var signature in cases)
            {
                wh.Verify(PAYLOAD.AsSpan(), Headers(MSG_ID, ts, signature));
            }

            var invalidCases = new[]
            {
                "v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc= v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc=",
                "v2," + valid.Split(',')[1],
                valid + "=",
                valid.Substring(0, valid.Length - 1),
                valid + "," + valid,
                " ",
            };
            foreach (var signature in invalidCases)
            {
                Assert.Throws<WebhookVerificationException>(() => wh.Verify(PAYLOAD.AsSpan(), Headers(MSG_ID, ts, signature)));
            }
        }

        [Fact]
        public void SpanVerifyMissingHeadersThrows()
        {
            var wh = new Webhook(SECRET);
            var timestamp = DateTimeOffset.UtcNow;
            var signature = wh.Sign(MSG_ID, timestamp, PAYLOAD);
            var ts = timestamp.ToUnixTimeSeconds().ToString();

            Assert.Throws<WebhookVerificationException>(() => wh.Verify(PAYLOAD.AsSpan(), Headers(null, ts, signature)));
            Assert.Throws<WebhookVerificationException>(() => wh.Verify(PAYLOAD.AsSpan(), Headers(MSG_ID, null, signature)));
            Assert.Throws<WebhookVerificationException>(() => wh.Verify(PAYLOAD.AsSpan(), Headers(MSG_ID, ts, null)));
            Assert.Throws<WebhookVerificationException>(() => wh.Verify(PAYLOAD.AsSpan(), Headers("", ts, signature)));
            Assert.Throws<WebhookVerificationException>(() => wh.Verify(PAYLOAD.AsSpan(), Headers(MSG_ID, "", signature)));
            Assert.Throws<WebhookVerificationException>(() => wh.Verify(PAYLOAD.AsSpan(), Headers(MSG_ID, ts, "")));
            Assert.Throws<ArgumentNullException>(() => wh.Verify(PAYLOAD.AsSpan(), null));
        }

        [Fact]
        public void SpanVerifyInvalidTimestampThrows()
        {
            var wh = new Webhook(SECRET);
            var signature = wh.Sign(MSG_ID, DateTimeOffset.UtcNow, PAYLOAD);

            foreach (var ts in new[] { "abc", "1.5", "99999999999999999999", long.MaxValue.ToString() })
            {
                Assert.Throws<WebhookVerificationException>(() => wh.Verify(PAYLOAD.AsSpan(), Headers(MSG_ID, ts, signature)));
            }
        }

        [Fact]
        public void SpanVerifyTooOldThrows()
        {
            var wh = new Webhook(SECRET);
            var timestamp = DateTimeOffset.UtcNow.AddSeconds(-1 * (TOLERANCE_IN_SECONDS + 1));

            var e = Assert.Throws<WebhookVerificationException>(() => wh.Verify(PAYLOAD.AsSpan(), SignedHeaders(wh, timestamp, PAYLOAD)));
            Assert.Equal("Message timestamp too old", e.Message);
        }

        [Fact]
        public void SpanVerifyTooNewThrows()
        {
            var wh = new Webhook(SECRET);
            var timestamp = DateTimeOffset.UtcNow.AddSeconds(TOLERANCE_IN_SECONDS + 10);

            var e = Assert.Throws<WebhookVerificationException>(() => wh.Verify(PAYLOAD.AsSpan(), SignedHeaders(wh, timestamp, PAYLOAD)));
            Assert.Equal("Message timestamp too new", e.Message);
        }

        [Theory]
        [InlineData(256 * 1024)]
        [InlineData(1024 * 1024)]
        [InlineData(16 * 1024 * 1024)]
        public void SpanLargePayload(int size)
        {
            var wh = new Webhook(SECRET);
            var timestamp = DateTimeOffset.UtcNow;
            // Mix in multi-byte chars so the byte length differs from the char length.
            var payload = string.Concat(Enumerable.Repeat("{\"a\":\"é\"}", size / 9 + 1)).Substring(0, size);

            var signature = wh.Sign(MSG_ID.AsSpan(), timestamp, payload.AsSpan());
            Assert.Equal(ExpectedSignature(MSG_ID, timestamp, payload), signature);
            Assert.Equal(signature, wh.Sign(MSG_ID, timestamp, payload));

            var headers = Headers(MSG_ID, timestamp.ToUnixTimeSeconds().ToString(), signature);
            wh.Verify(payload.AsSpan(), headers);
            Assert.Throws<WebhookVerificationException>(() => wh.Verify(payload.AsSpan(1), headers));
        }

        [Fact]
        public void SpanSignChunkBoundaries()
        {
            // The content is encoded in chunks: put surrogate pairs and multi-byte chars across every offset around
            // a few chunk boundaries.
            var wh = new Webhook(SECRET);
            var timestamp = DateTimeOffset.FromUnixTimeSeconds(1614265330);
            for (var prefix = 1000; prefix < 1030; prefix++)
            {
                var payload = new string('a', prefix) + string.Concat(Enumerable.Repeat("😀é€", 600));
                Assert.Equal(ExpectedSignature(MSG_ID, timestamp, payload), wh.Sign(MSG_ID.AsSpan(), timestamp, payload.AsSpan()));

                var invalid = new string('a', prefix) + "\ud800" + new string('b', 2000);
                Assert.Throws<EncoderFallbackException>(() => wh.Sign(MSG_ID.AsSpan(), timestamp, invalid.AsSpan()));
                Assert.Throws<EncoderFallbackException>(() => wh.Sign(MSG_ID.AsSpan(), timestamp, (invalid + "\udc00").Substring(prefix + 1).AsSpan()));
            }
        }

        [Theory]
        [InlineData(PAYLOAD)]
        [InlineData(null)]
        public void SpanVerifyAllocationDoesNotGrowWithPayload(string payload)
        {
            var wh = new Webhook(SECRET);
            var timestamp = DateTimeOffset.UtcNow;
            // null stands for a large payload, which isn't allowed as an attribute argument.
            payload = payload ?? new string('a', 1024 * 1024);
            Func<string, string> headers = SignedHeaders(wh, timestamp, payload);
            var multiSignatureHeaders = Headers(
                MSG_ID,
                timestamp.ToUnixTimeSeconds().ToString(),
                "v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc= " + wh.Sign(MSG_ID, timestamp, payload));

            // Warm up (JIT, static initialisation).
            for (var i = 0; i < 10; i++)
            {
                wh.Verify(payload.AsSpan(), headers);
                wh.Verify(payload.AsSpan(), multiSignatureHeaders);
            }

            var before = GC.GetAllocatedBytesForCurrentThread();
            for (var i = 0; i < 100; i++)
            {
                wh.Verify(payload.AsSpan(), headers);
                wh.Verify(payload.AsSpan(), multiSignatureHeaders);
            }
            var allocatedPerVerify = (GC.GetAllocatedBytesForCurrentThread() - before) / 200;

            // A small, fixed amount, whatever the payload size: the payload is never copied.
            Assert.InRange(allocatedPerVerify, 1, 8 * 1024);
        }
    }
}
