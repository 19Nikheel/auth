package com.authservice.dto.response;

import java.util.List;

public record BulkRegistrationResponse(
        int success,
        int skipped,
        List<BulkError> errors
) {
    public record BulkError(
            int row,
            String reason
    ) {}
}
