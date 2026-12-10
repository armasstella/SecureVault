package mx.uv.securevault.dataaccess.model;

public enum AuditEventType
{
    ORDER_REGISTERED(Outcome.SUCCESS, true),
    ORDER_APPROVED(Outcome.SUCCESS, true),
    ORDER_REJECTED(Outcome.SUCCESS, true),
    LOGIN_PASSWORD_VERIFIED(Outcome.SUCCESS, false),
    LOGIN_PASSWORD_REJECTED(Outcome.REJECTED, false),
    LOGIN_PASSWORD_ERROR(Outcome.ERROR, false),
    LOGIN_MFA_VERIFIED(Outcome.SUCCESS, false),
    LOGIN_MFA_REJECTED(Outcome.REJECTED, false),
    LOGIN_MFA_ERROR(Outcome.ERROR, false),
    ACCESS_DENIED(Outcome.REJECTED, false),
    SESSION_REVOKED(Outcome.SUCCESS, false),
    ORDER_REGISTRATION_REJECTED(Outcome.REJECTED, false),
    ORDER_REGISTRATION_ERROR(Outcome.ERROR, false),
    ORDER_DECISION_REJECTED(Outcome.REJECTED, false),
    ORDER_DECISION_ERROR(Outcome.ERROR, false);

    private final Outcome outcome;
    private final boolean orderRequired;

    AuditEventType(Outcome outcome, boolean orderRequired)
    {
        this.outcome = outcome;
        this.orderRequired = orderRequired;
    }

    public String getOutcome()
    {
        String name = outcome.name();
        return name;
    }

    public boolean requiresOrder()
    {
        return orderRequired;
    }

    public static AuditEventType fromStored(String code, String outcome)
    {
        AuditEventType eventType = null;
        for (AuditEventType type : values())
        {
            if (type.name().equals(code) && type.outcome.name().equals(outcome))
            {
                eventType = type;
            }
        }
        return eventType;
    }

    private enum Outcome
    {
        SUCCESS,
        REJECTED,
        ERROR
    }
}
