package mx.uv.securevault.client.service;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;
import mx.uv.securevault.client.communication.SecureClient;
import mx.uv.securevault.contracts.protocol.AuditProtocol;
import mx.uv.securevault.contracts.protocol.ProtocolMessage;
import mx.uv.securevault.contracts.protocol.RequestType;
import mx.uv.securevault.contracts.protocol.ResultCode;

public final class AuditService
{
    private static final int MAX_ORDER_ROWS = 10000;
    private static final int MAX_EVENT_ROWS = 10000;
    private static final long PAGE_INTERVAL_MS = 200;
    private static final Logger LOGGER = Logger.getLogger(AuditService.class.getName());
    private final SecureClient client;
    private final AuditProtocol protocol = new AuditProtocol();
    private final List<AuditProtocol.Row> orders = new ArrayList<AuditProtocol.Row>();
    private final List<AuditProtocol.Row> events = new ArrayList<AuditProtocol.Row>();
    private AuditProtocol.Chain chain;
    private boolean ordersComplete;
    private boolean eventsComplete;

    public AuditService(SecureClient client)
    {
        this.client = client;
    }

    public ResultCode refresh(String token, boolean verify)
    {
        clear();
        RequestType type = RequestType.LIST_AUDIT_ORDERS;
        if (verify)
        {
            type = RequestType.AUDIT_ORDERS;
        }
        ResultCode orderStatus = readPages(token, type);
        ResultCode status = orderStatus;
        if (orderStatus != ResultCode.INVALID_TOKEN && orderStatus != ResultCode.FORBIDDEN)
        {
            ResultCode eventStatus = readPages(token, RequestType.LIST_AUDIT_RECORDS);
            status = combine(orderStatus, eventStatus);
            if (verify && status != ResultCode.INVALID_TOKEN && status != ResultCode.FORBIDDEN)
            {
                if (waitForNextPage())
                {
                    status = combine(status, readChain(token));
                }
                else
                {
                    status = ResultCode.INTERNAL_ERROR;
                }
            }
        }
        return status;
    }

    public AuditReport getReport()
    {
        AuditReport report = new AuditReport(new AuditReport.Section(orders, ordersComplete),
            new AuditReport.Section(events, eventsComplete), chain);
        return report;
    }

    public void clear()
    {
        orders.clear();
        events.clear();
        chain = null;
        ordersComplete = false;
        eventsComplete = false;
    }

    private ResultCode readPages(String token, RequestType type)
    {
        boolean orderPage = type != RequestType.LIST_AUDIT_RECORDS;
        List<AuditProtocol.Row> rows = events;
        int maximum = MAX_EVENT_ROWS;
        int pageSize = AuditProtocol.EVENT_PAGE_SIZE;
        if (orderPage)
        {
            rows = orders;
            maximum = MAX_ORDER_ROWS;
            pageSize = AuditProtocol.ORDER_PAGE_SIZE;
        }
        String cursor = "";
        boolean complete = false;
        ResultCode status = ResultCode.SUCCESS;
        while (!complete && status == ResultCode.SUCCESS && rows.size() < maximum)
        {
            if (waitForNextPage())
            {
                ProtocolMessage<ResultCode> reply = client.protectedRequest(type, token, cursorBytes(cursor, orderPage));
                status = readStatus(reply);
                if (status == ResultCode.SUCCESS)
                {
                    List<AuditProtocol.Row> page = protocol.decodeRows(reply.getPayload(), orderPage);
                    if (page == null || !advances(cursor, page, orderPage))
                    {
                        status = ResultCode.INTERNAL_ERROR;
                    }
                    else
                    {
                        rows.addAll(page);
                        complete = page.size() < pageSize;
                        if (!page.isEmpty())
                        {
                            cursor = page.get(page.size() - 1).getIdentifier();
                        }
                    }
                }
                clearReply(reply);
            }
            else
            {
                status = ResultCode.INTERNAL_ERROR;
            }
        }
        if (orderPage)
        {
            ordersComplete = complete;
        }
        else
        {
            eventsComplete = complete;
        }
        return status;
    }

    private byte[] cursorBytes(String cursor, boolean orderPage)
    {
        byte[] bytes;
        if (orderPage)
        {
            bytes = protocol.orderCursor(cursor);
        }
        else
        {
            long id = 0;
            if (!cursor.isEmpty())
            {
                id = Long.parseLong(cursor);
            }
            bytes = ByteBuffer.allocate(Long.BYTES).putLong(id).array();
        }
        return bytes;
    }

    private boolean advances(String cursor, List<AuditProtocol.Row> page, boolean orderPage)
    {
        boolean advances = cursor.isEmpty() || page.isEmpty();
        if (!advances)
        {
            String next = page.get(0).getIdentifier();
            if (orderPage)
            {
                advances = next.compareTo(cursor) > 0;
            }
            else
            {
                advances = Long.parseLong(next) > Long.parseLong(cursor);
            }
        }
        return advances;
    }

    private boolean waitForNextPage()
    {
        boolean waited = false;
        try
        {
            Thread.sleep(PAGE_INTERVAL_MS);
            waited = true;
        }
        catch (InterruptedException exception)
        {
            Thread.currentThread().interrupt();
            LOGGER.warning("Se interrumpió la consulta de auditoría.");
        }
        return waited;
    }

    private ResultCode readChain(String token)
    {
        ProtocolMessage<ResultCode> reply = client.protectedRequest(RequestType.AUDIT_INTEGRITY, token, new byte[0]);
        ResultCode status = readStatus(reply);
        if (status == ResultCode.SUCCESS)
        {
            chain = protocol.decodeChain(reply.getPayload());
            if (chain == null)
            {
                status = ResultCode.INTERNAL_ERROR;
            }
        }
        clearReply(reply);
        return status;
    }

    private ResultCode combine(ResultCode previous, ResultCode next)
    {
        ResultCode status = previous;
        if (previous == ResultCode.SUCCESS || next == ResultCode.INVALID_TOKEN || next == ResultCode.FORBIDDEN)
        {
            status = next;
        }
        return status;
    }

    private ResultCode readStatus(ProtocolMessage<ResultCode> reply)
    {
        ResultCode status = ResultCode.INTERNAL_ERROR;
        if (reply != null)
        {
            status = reply.getCode();
        }
        return status;
    }

    private void clearReply(ProtocolMessage<ResultCode> reply)
    {
        if (reply != null)
        {
            reply.clearPayload();
        }
    }
}
