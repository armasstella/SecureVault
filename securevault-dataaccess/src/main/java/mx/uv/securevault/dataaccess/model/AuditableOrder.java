package mx.uv.securevault.dataaccess.model;

public final class AuditableOrder
{
    private final StoredOrder order;
    private final State state;
    private final DecisionEvidence decisionEvidence;

    public AuditableOrder(StoredOrder order, State state, DecisionEvidence decisionEvidence)
    {
        this.order = order;
        this.state = state;
        this.decisionEvidence = decisionEvidence;
    }

    public StoredOrder getOrder()
    {
        return order;
    }

    public String getStatus()
    {
        return state.status;
    }

    public boolean isHistoryConsistent()
    {
        return state.historyConsistent;
    }

    public DecisionEvidence getDecisionEvidence()
    {
        return decisionEvidence;
    }

    public static final class State
    {
        private final String status;
        private final boolean historyConsistent;

        public State(String status, boolean historyConsistent)
        {
            this.status = status;
            this.historyConsistent = historyConsistent;
        }
    }

    public static final class DecisionEvidence
    {
        private final Long authorizerId;
        private final Long decidedAtMs;
        private final Proof proof;

        public DecisionEvidence(Long authorizerId, Long decidedAtMs, Proof proof)
        {
            this.authorizerId = authorizerId;
            this.decidedAtMs = decidedAtMs;
            this.proof = proof;
        }

        public Long getAuthorizerId()
        {
            return authorizerId;
        }

        public Long getDecidedAtMs()
        {
            return decidedAtMs;
        }

        public Proof getProof()
        {
            return proof;
        }
    }

    public static final class Proof
    {
        private final byte[] signature;
        private final byte[] keyFingerprint;

        public Proof(byte[] signature, byte[] keyFingerprint)
        {
            this.signature = signature;
            this.keyFingerprint = keyFingerprint;
        }

        public byte[] getSignature()
        {
            return signature;
        }

        public byte[] getKeyFingerprint()
        {
            return keyFingerprint;
        }
    }
}
