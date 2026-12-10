package mx.uv.securevault.dataaccess.model;

public final class AuditEventRecord
{
    private final long id;
    private final long eventAtMs;
    private final EventDetails details;

    public AuditEventRecord(long id, long eventAtMs, EventDetails details)
    {
        this.id = id;
        this.eventAtMs = eventAtMs;
        this.details = details;
    }

    public long getId()
    {
        return id;
    }

    public long getEventAtMs()
    {
        return eventAtMs;
    }

    public EventDetails getDetails()
    {
        return details;
    }

    public static final class EventDetails
    {
        private final String code;
        private final String outcome;

        public EventDetails(String code, String outcome)
        {
            this.code = code;
            this.outcome = outcome;
        }

        public String getCode()
        {
            return code;
        }

        public String getOutcome()
        {
            return outcome;
        }
    }
}
