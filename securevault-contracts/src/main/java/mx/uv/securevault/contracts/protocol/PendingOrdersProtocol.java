package mx.uv.securevault.contracts.protocol;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

public final class PendingOrdersProtocol
{
    public static final int MAX_PENDING_ORDERS = 100;
    public static final int ID_BYTES = DecisionProtocol.ID_BYTES;

    public byte[] encode(List<byte[]> ids)
    {
        byte[] payload = null;
        if (ids.size() <= MAX_PENDING_ORDERS)
        {
            ByteBuffer buffer = ByteBuffer.allocate(Integer.BYTES + ids.size() * ID_BYTES);
            buffer.putInt(ids.size());
            boolean valid = true;
            for (byte[] id : ids)
            {
                if (id != null && id.length == ID_BYTES)
                {
                    buffer.put(id);
                }
                else
                {
                    valid = false;
                }
            }
            if (valid)
            {
                payload = buffer.array();
            }
        }
        return payload;
    }

    public List<byte[]> decode(byte[] payload)
    {
        List<byte[]> ids = null;
        if (payload != null && payload.length >= Integer.BYTES)
        {
            ByteBuffer buffer = ByteBuffer.wrap(payload);
            int count = buffer.getInt();
            if (count >= 0 && count <= MAX_PENDING_ORDERS && buffer.remaining() == count * ID_BYTES)
            {
                ids = new ArrayList<byte[]>(count);
                for (int index = 0; index < count; index++)
                {
                    byte[] id = new byte[ID_BYTES];
                    buffer.get(id);
                    ids.add(id);
                }
            }
        }
        return ids;
    }
}
