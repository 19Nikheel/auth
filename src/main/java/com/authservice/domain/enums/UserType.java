package com.authservice.domain.enums;

public enum UserType {
    TYPE_MAU,        // Main App User — universal identity, can create clients
    TYPE_STANDARD,   // Standard User — universal identity, id+pass only
    TYPE_PRESIGNED,  // Pre-signed URL User — registered via presigned URL
    TYPE_CLIENT_ONLY // Client-locked User — can only access one specific client
}
