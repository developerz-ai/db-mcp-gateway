ALTER TABLE audit_calls
    ADD COLUMN result_digest BYTEA,
    ADD COLUMN result_digest_key_id TEXT,
    ADD CHECK ((result_digest IS NULL) = (result_digest_key_id IS NULL)) NOT VALID,
    ADD CHECK (CASE WHEN octet_length(result_digest) > 0 THEN
        get_byte(result_digest, 0) <> 1 OR octet_length(result_digest) = 33
        ELSE result_digest IS NULL END) NOT VALID;
