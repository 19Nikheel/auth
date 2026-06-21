package com.authservice.domain.enums;

public enum RoleSource {
    AUTH_DB,  // Roles stored in this auth service's database
    OWN_DB   // Roles fetched from client's own external API
}
