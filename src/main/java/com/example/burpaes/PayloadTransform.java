package com.example.burpaes;
/** Supported envelope locations. All conversions are explicit in CryptoEnvelope. */
public final class PayloadTransform {
    public enum Location { NONE, RAW_BODY, JSON_FIELD, FORM_FIELD, QUERY_PARAM }
    private PayloadTransform() {}
}
