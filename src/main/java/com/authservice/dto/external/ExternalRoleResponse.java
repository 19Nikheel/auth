package com.authservice.dto.external;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

public record ExternalRoleResponse(
        @JsonProperty("roles")
        List<String> roles
) {}
