package mx.uv.securevault.dataaccess.model;

public final class AuditChainVerification
{
    private final boolean valid;
    private final long verifiedRecords;
    private final long firstInvalidId;

    public AuditChainVerification(boolean valid, long verifiedRecords, long firstInvalidId)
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
