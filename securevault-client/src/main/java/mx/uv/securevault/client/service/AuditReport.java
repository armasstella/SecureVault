package mx.uv.securevault.client.service;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import mx.uv.securevault.contracts.protocol.AuditProtocol;

public final class AuditReport
{
    private final Section orders;
    private final Section events;
    private final AuditProtocol.Chain chain;

    public AuditReport(Section orders, Section events, AuditProtocol.Chain chain)
    {
        this.orders = orders;
        this.events = events;
        this.chain = chain;
    }

    public Section getOrders()
    {
        return orders;
    }

    public Section getEvents()
    {
        return events;
    }

    public AuditProtocol.Chain getChain()
    {
        return chain;
    }

    public static final class Section
    {
        private final List<AuditProtocol.Row> rows;
        private final boolean complete;

        public Section(List<AuditProtocol.Row> rows, boolean complete)
        {
            this.rows = Collections.unmodifiableList(new ArrayList<AuditProtocol.Row>(rows));
            this.complete = complete;
        }

        public List<AuditProtocol.Row> getRows()
        {
            return rows;
        }

        public boolean isComplete()
        {
            return complete;
        }
    }
}
