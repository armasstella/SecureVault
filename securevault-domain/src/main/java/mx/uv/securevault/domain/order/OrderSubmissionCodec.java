package mx.uv.securevault.domain.order;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class OrderSubmissionCodec
{
    public static final int MAX_DOCUMENT_BYTES = 5 * 1024 * 1024;
    public static final int SIGNATURE_BYTES = 256;
    private static final byte[] PDF_HEADER = "%PDF-".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PDF_END = "%%EOF".getBytes(StandardCharsets.US_ASCII);
    private final OrderSignatureEncoder encoder = new OrderSignatureEncoder();

    public byte[] encode(Order order, byte[] document, byte[] signature)
    {
        byte[] payload = null;
        if (order != null && isPdf(document) && signature != null && signature.length == SIGNATURE_BYTES)
        {
            byte[] canonical = encoder.encode(order);
            payload = ByteBuffer.allocate(Integer.BYTES + canonical.length + SIGNATURE_BYTES + document.length)
                .putInt(canonical.length).put(canonical).put(signature).put(document).array();
            Arrays.fill(canonical, (byte) 0);
        }
        return payload;
    }

    public OrderSubmission decode(byte[] payload, int offset)
    {
        OrderSubmission submission = null;
        if (payload != null && offset >= 0 && offset <= payload.length - Integer.BYTES)
        {
            ByteBuffer buffer = ByteBuffer.wrap(payload, offset, payload.length - offset);
            int length = buffer.getInt();
            if (validLengths(length, buffer.remaining()))
            {
                submission = decodeSubmission(buffer, length);
            }
        }
        return submission;
    }

    public boolean isPdf(byte[] document)
    {
        boolean valid = document != null && document.length >= PDF_HEADER.length + PDF_END.length
            && document.length <= MAX_DOCUMENT_BYTES;
        if (valid)
        {
            int end = document.length;
            while (end > PDF_HEADER.length && isPdfWhitespace(document[end - 1]))
            {
                end--;
            }
            valid = matches(document, PDF_HEADER, 0) && matches(document, PDF_END, end - PDF_END.length);
        }
        return valid;
    }

    private boolean validLengths(int canonicalLength, int remaining)
    {
        boolean valid = canonicalLength > 0 && canonicalLength <= OrderSignatureEncoder.MAX_ENCODED_BYTES
            && remaining > canonicalLength + SIGNATURE_BYTES
            && remaining - canonicalLength - SIGNATURE_BYTES <= MAX_DOCUMENT_BYTES;
        return valid;
    }

    private OrderSubmission decodeSubmission(ByteBuffer buffer, int length)
    {
        byte[] canonical = new byte[length];
        buffer.get(canonical);
        Order order = encoder.decode(canonical);
        Arrays.fill(canonical, (byte) 0);
        OrderSubmission submission = null;
        if (order != null)
        {
            byte[] signature = new byte[SIGNATURE_BYTES];
            buffer.get(signature);
            byte[] document = new byte[buffer.remaining()];
            buffer.get(document);
            submission = new OrderSubmission(order, document, signature);
        }
        return submission;
    }

    private boolean matches(byte[] document, byte[] marker, int offset)
    {
        boolean matches = offset >= 0 && offset <= document.length - marker.length;
        for (int index = 0; matches && index < marker.length; index++)
        {
            matches = document[offset + index] == marker[index];
        }
        return matches;
    }

    private boolean isPdfWhitespace(byte value)
    {
        boolean whitespace = value == ' ' || value == '\r' || value == '\n' || value == '\t' || value == '\f';
        return whitespace;
    }
}
