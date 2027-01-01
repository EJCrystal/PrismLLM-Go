import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Generates JVM interoperability fixtures for Kotlin's encrypted outbox format.
 *
 * <p>The cipher parameters and envelope encoding match CredentialCipher and
 * DurableWriteOutbox. The public fixture key is 32 bytes with value 7; these
 * files contain synthetic data only. Run from the Go repository root with
 * {@code java internal/gateway/testdata/LegacyCompensationFixtures.java}.
 */
class LegacyCompensationFixtures {
    /**
     * Regenerates request-v2, audit-v1 and outcome-v1 fixtures using the JCA provider.
     *
     * @param args unused command-line arguments
     * @throws Exception if fixture encryption or publication fails
     */
    public static void main(String[] args) throws Exception {
        write(1, "11111111-1111-4111-8111-111111111111", 2, """
            {
              "kind":"request","id":"11111111-1111-4111-8111-111111111111",
              "quotaReceiptId":"jvm-client-quota","logReceiptId":"jvm-request-log",
              "clientKeyId":"client","period":42,"quotaRevision":2,"tokens":12,"usdCost":"0.12500001",
              "channelQuotaCharges":[{"channelId":"channel","channelKeyId":"key","period":41,"resetRevision":3,
                "receiptId":"jvm-channel-quota","tokens":12,"usdCost":"0.12500001"}],
              "requestLog":{
                "requestId":"legacy-jvm-request","alias":"model","protocol":"responses","statusCode":200,"totalMs":120,
                "usageKnown":true,"inputTokens":2,"outputTokens":10,"totalTokens":12,
                "costAmount":"0.12500001","costCurrency":"USD","pricingMode":"token",
                "inputPricePerMillion":"0.12345678","outputPricePerMillion":"1.2","priceTiersJson":"[]",
                "createdAt":4242,"stream":true,"firstTokenMs":0,"upstreamAttempts":1,
                "attemptsJson":ATTEMPTS,
                "requestBody":"legacy private request body","requestBodySizeBytes":120,
                "requestBodySizeExact":false,"requestBodyTruncated":true
              }
            }
            """);
        write(2, "22222222-2222-4222-8222-222222222222", 0, """
            {"kind":"audit","id":"22222222-2222-4222-8222-222222222222","createdAt":4243,
             "audit":{"actor":"legacy operator","action":"settings.update","method":"PUT","path":"/admin/api/settings",
               "statusCode":200,"requestId":"legacy-jvm-audit","sourceIp":"192.0.2.20","createdAt":4243,
               "details":{"enabled":false}}}
            """);
        write(3, "33333333-3333-4333-8333-333333333333", 1, """
            {"kind":"outcome","id":"33333333-3333-4333-8333-333333333333",
             "outcomeReceiptId":"jvm-key-outcome","createdAt":4244,"requestId":"legacy-jvm-request",
             "channelId":"channel","keyId":"key","signalType":"response","httpStatus":401,"responseBody":"denied"}
            """);
    }

    /**
     * Encrypts and writes a single outbox file with the event ID as AAD.
     *
     * @param sequence original ordered filename prefix
     * @param id event identity stored both inside and outside the ciphertext
     * @param version envelope version; zero omits the field to exercise v1 defaults
     * @param payload synthetic Kotlin-compatible payload JSON
     * @throws Exception if encryption or file writing fails
     */
    private static void write(int sequence, String id, int version, String payload) throws Exception {
        String attempts = """
            [{"index":1,"channelId":"channel","channelKeyId":"key","statusCode":200,
              "billing":{"inputTokens":2,"outputTokens":10,"costUsd":"0.12500001"}}]
            """;
        payload = payload.replace("ATTEMPTS", jsonString(attempts));
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 7);
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(id.getBytes(StandardCharsets.UTF_8));
        String ciphertext = Base64.getEncoder().encodeToString(cipher.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
        String envelope = "{\"id\":\"" + id + "\",\"nonce\":\"" + Base64.getEncoder().encodeToString(nonce)
            + "\",\"ciphertext\":\"" + ciphertext + "\"" + (version == 0 ? "" : ",\"version\":" + version) + "}\n";
        Path directory = Path.of("internal/gateway/testdata/legacy-compensation");
        Files.createDirectories(directory);
        Files.writeString(directory.resolve(String.format("%020d-%s.event", sequence, id)), envelope, StandardCharsets.UTF_8);
    }

    /**
     * Quotes the nested attempt snapshot without introducing a JSON dependency.
     *
     * @param text nested JSON to store as an outbox string field
     * @return JSON string literal containing the supplied text
     */
    private static String jsonString(String text) {
        StringBuilder encoded = new StringBuilder();
        encoded.append((char) 34);
        for (char value : text.toCharArray()) {
            if (value == 34 || value == 92) {
                encoded.append((char) 92).append(value);
            } else if (value == 10) {
                encoded.append((char) 92).append('n');
            } else {
                encoded.append(value);
            }
        }
        return encoded.append((char) 34).toString();
    }
}
