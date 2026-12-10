package mx.uv.securevault.contracts.protocol;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

public final class AuditProtocol
{
    public static final int ORDER_PAGE_SIZE = 5;
    public static final int EVENT_PAGE_SIZE = 100;
    public static final int ORDER_ID_BYTES = 16;
    private static final int HEX_RADIX = 16;
    private static final int HEX_DIGITS_PER_BYTE = 2;
    private static final int NIBBLE_BITS = 4;
    private static final int BYTE_MASK = 0xff;
    private static final int NIBBLE_MASK = 0x0f;
    private static final int HEX_ID_LENGTH = ORDER_ID_BYTES * HEX_DIGITS_PER_BYTE;
    private static final int MAX_PAGE_BYTES = 16384;
    private static final int CHAIN_BYTES = Byte.BYTES + Long.BYTES * 2;
    private static final Pattern HEX_ID = Pattern.compile("[0-9a-f]{32}");
    private static final Pattern DECIMAL_ID = Pattern.compile("[1-9][0-9]{0,18}");
    private static final Pattern TOKEN = Pattern.compile("[A-Z_]{1,48}");
    private static final String FIELD_SEPARATOR = "\t";
    private static final String ROW_SEPARATOR = "\n";
    private static final int FIELD_COUNT = 4;

    public byte[] orderCursor(String identifier)
    {
        byte[] id = null;
        if (identifier.isEmpty())
        {
            id = new byte[0];
        }
        else if (HEX_ID.matcher(identifier).matches())
        {
            id = new byte[ORDER_ID_BYTES];
            for (int index = 0; index < id.length; index++)
            {
                int offset = index * HEX_DIGITS_PER_BYTE;
                id[index] = (byte) Integer.parseInt(identifier.substring(offset, offset + HEX_DIGITS_PER_BYTE), HEX_RADIX);
            }
        }
        return id;
    }

    public String orderIdentifier(byte[] id)
    {
        String identifier = null;
        if (id != null && id.length == ORDER_ID_BYTES)
        {
            StringBuilder hex = new StringBuilder(HEX_ID_LENGTH);
            for (byte value : id)
            {
                hex.append(Character.forDigit((value & BYTE_MASK) >>> NIBBLE_BITS, HEX_RADIX));
                hex.append(Character.forDigit(value & NIBBLE_MASK, HEX_RADIX));
            }
            identifier = hex.toString();
        }
        return identifier;
    }

    public byte[] encodeRows(List<Row> rows)
    {
        StringBuilder encodedRows = new StringBuilder();
        for (Row row : rows)
        {
            encodedRows.append(row.getIdentifier()).append(FIELD_SEPARATOR).append(row.getTimestamp())
                .append(FIELD_SEPARATOR).append(row.getCategory()).append(FIELD_SEPARATOR)
                .append(row.getOutcome()).append(ROW_SEPARATOR);
        }
        byte[] encoded = encodedRows.toString().getBytes(StandardCharsets.US_ASCII);
        return encoded;
    }

    public List<Row> decodeRows(byte[] payload, boolean orders)
    {
        List<Row> rows = null;
        if (payload != null && payload.length <= MAX_PAGE_BYTES)
        {
            rows = new ArrayList<Row>();
            if (payload.length > 0)
            {
                String text = new String(payload, StandardCharsets.US_ASCII);
                rows = decodePage(text, orders);
            }
        }
        return rows;
    }

    public String safeToken(String value)
    {
        String token = "INVALID";
        if (value != null && TOKEN.matcher(value).matches())
        {
            token = value;
        }
        return token;
    }

    public byte[] encodeChain(Chain chain)
    {
        byte valid = 0;
        if (chain.isValid())
        {
            valid = 1;
        }
        byte[] payload = ByteBuffer.allocate(CHAIN_BYTES).put(valid).putLong(chain.getVerifiedRecords())
            .putLong(chain.getFirstInvalidId()).array();
        return payload;
    }

    public Chain decodeChain(byte[] payload)
    {
        Chain chain = null;
        if (payload != null && payload.length == CHAIN_BYTES)
        {
            ByteBuffer buffer = ByteBuffer.wrap(payload);
            byte valid = buffer.get();
            long verified = buffer.getLong();
            long firstInvalidId = buffer.getLong();
            if (verified >= 0 && ((valid == 1 && firstInvalidId == -1) || (valid == 0 && firstInvalidId >= 0)))
            {
                chain = new Chain(valid == 1, verified, firstInvalidId);
            }
        }
        return chain;
    }

    private List<Row> decodePage(String text, boolean orders)
    {
        List<Row> rows = new ArrayList<Row>();
        String[] lines = text.split(ROW_SEPARATOR, -1);
        int maximum = EVENT_PAGE_SIZE;
        if (orders)
        {
            maximum = ORDER_PAGE_SIZE;
        }
        boolean valid = lines.length <= maximum + 1 && lines[lines.length - 1].isEmpty();
        String previous = "";
        int index = 0;
        while (valid && index < lines.length - 1)
        {
            Row row = decodeRow(lines[index], orders);
            valid = row != null && follows(previous, row.getIdentifier(), orders);
            if (valid)
            {
                rows.add(row);
                previous = row.getIdentifier();
            }
            index++;
        }
        if (!valid)
        {
            rows = null;
        }
        return rows;
    }

    private boolean follows(String previous, String identifier, boolean orders)
    {
        boolean ordered = previous.isEmpty();
        if (!ordered && orders)
        {
            ordered = identifier.compareTo(previous) > 0;
        }
        else if (!ordered)
        {
            ordered = Long.parseLong(identifier) > Long.parseLong(previous);
        }
        return ordered;
    }

    private Row decodeRow(String line, boolean orders)
    {
        Row row = null;
        String[] fields = line.split(FIELD_SEPARATOR, -1);
        if (fields.length == FIELD_COUNT && validIdentifier(fields[0], orders)
            && TOKEN.matcher(fields[2]).matches() && TOKEN.matcher(fields[3]).matches()
            && (!orders || validVerification(fields[3])))
        {
            try
            {
                long timestamp = Long.parseLong(fields[1]);
                row = new Row(fields[0], timestamp, new Details(fields[2], fields[3]));
            }
            catch (NumberFormatException exception)
            {
                row = null;
            }
        }
        return row;
    }

    private boolean validVerification(String outcome)
    {
        boolean valid = false;
        for (Verification verification : Verification.values())
        {
            if (verification.name().equals(outcome))
            {
                valid = true;
            }
        }
        return valid;
    }

    private boolean validIdentifier(String identifier, boolean orders)
    {
        boolean valid = HEX_ID.matcher(identifier).matches();
        if (!orders)
        {
            valid = DECIMAL_ID.matcher(identifier).matches();
            if (valid)
            {
                try
                {
                    Long.parseLong(identifier);
                }
                catch (NumberFormatException exception)
                {
                    valid = false;
                }
            }
        }
        return valid;
    }

    public enum Verification
    {
        NOT_VERIFIED,
        VALID,
        INVALID,
        ERROR
    }

    public static final class Row
    {
        private final String identifier;
        private final long timestamp;
        private final Details details;

        public Row(String identifier, long timestamp, Details details)
        {
            this.identifier = identifier;
            this.timestamp = timestamp;
            this.details = details;
        }

        public String getIdentifier()
        {
            return identifier;
        }

        public long getTimestamp()
        {
            return timestamp;
        }

        public String getCategory()
        {
            return details.category;
        }

        public String getOutcome()
        {
            return details.outcome;
        }
    }

    public static final class Details
    {
        private final String category;
        private final String outcome;

        public Details(String category, String outcome)
        {
            this.category = category;
            this.outcome = outcome;
        }
    }

    public static final class Chain
    {
        private final boolean valid;
        private final long verifiedRecords;
        private final long firstInvalidId;

        public Chain(boolean valid, long verifiedRecords, long firstInvalidId)
        {
            this.valid = valid;
            this.verifiedRecords = verifiedRecords;
            this.firstInvalidId = firstInvalidId;
        }

        public boolean isValid()
        {
            return valid;
        }

        public long getVerifiedRecords()
        {
            return verifiedRecords;
        }

        public long getFirstInvalidId()
        {
            return firstInvalidId;
        }
    }
}
