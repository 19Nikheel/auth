package com.authservice.domain.entity;

import com.authservice.domain.enums.RoleSource;
import jakarta.persistence.*;
import lombok.*;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@Entity
@Table(name = "oauth_clients", uniqueConstraints = {
        @UniqueConstraint(columnNames = "clientId")
})
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class OAuthClient {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(nullable = false, unique = true)
    private String clientId;

    @Column(nullable = false)
    private String clientSecret;

    @Column(nullable = false)
    private String name;

    @Column
    private String description;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "oauth_client_redirect_uris", joinColumns = @JoinColumn(name = "client_id"))
    @Column(name = "redirect_uri")
    @Builder.Default
    private List<String> redirectUris = new ArrayList<>();

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "oauth_client_scopes", joinColumns = @JoinColumn(name = "client_id"))
    @Column(name = "scope")
    @Builder.Default
    private List<String> scopes = new ArrayList<>();

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "oauth_client_grant_types", joinColumns = @JoinColumn(name = "client_id"))
    @Column(name = "grant_type")
    @Builder.Default
    private List<String> grantTypes = new ArrayList<>();

    @Builder.Default
    @Column(nullable = false)
    private boolean deviceVerification = false;

    @Builder.Default
    @Column(nullable = false)
    private boolean refreshTokenRotation = true;

    @Builder.Default
    @Column(nullable = false)
    private boolean reuseExpiryOnRotation = false;

    @Builder.Default
    @Column(nullable = false)
    private int tokenExpirySeconds = 3600;

    @Builder.Default
    @Column(nullable = false)
    private int refreshTokenExpirySeconds = 86400;

    @Builder.Default
    @Column(nullable = false)
    private boolean enableBaseRole = true;

    @Builder.Default
    @Column(nullable = false)
    private boolean presignedUrlEnabled = false;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    @Builder.Default
    private RoleSource roleSource = RoleSource.AUTH_DB;

    @Column
    private String externalRoleApiUrl;

    @Column
    private String externalRoleApiKey;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "oauth_client_defined_roles", joinColumns = @JoinColumn(name = "client_id"))
    @Column(name = "role")
    @Builder.Default
    private List<String> definedRoles = new ArrayList<>();

    @Column(nullable = false)
    private UUID createdByMauId;

    @Column(nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @PrePersist
    protected void onCreate() {
        this.createdAt = LocalDateTime.now();
    }
}
