package mx.uv.securevault.domain.primitives;

import java.nio.ByteBuffer;
import java.util.UUID;

public final class OrderId
{
    public static final int BYTE_LENGTH = 16;
    private static final int RANDOM_VERSION = 4;
    private static final int STANDARD_VARIANT = 2;
    private final UUID value;

    private OrderId(UUID value)
    {
        this.value = value;
    }

    public static OrderId generate()
    {
        OrderId id = new OrderId(UUID.randomUUID());
        return id;
    }

    public static OrderId create(UUID value)
    {
        OrderId id = null;
        if (value != null && value.version() == RANDOM_VERSION && value.variant() == STANDARD_VARIANT)
        {
            id = new OrderId(value);
        }
        return id;
    }

    public static OrderId fromBytes(byte[] bytes)
    {
        OrderId id = null;
        if (bytes != null && bytes.length == BYTE_LENGTH)
        {
            ByteBuffer buffer = ByteBuffer.wrap(bytes);
            UUID uuid = new UUID(buffer.getLong(), buffer.getLong());
            id = create(uuid);
        }
        return id;
    }

    public UUID getValue()
    {
        return value;
    }

    public byte[] toBytes()
    {
        byte[] bytes = ByteBuffer.allocate(BYTE_LENGTH)
            .putLong(value.getMostSignificantBits()).putLong(value.getLeastSignificantBits()).array();
        return bytes;
    }
}
