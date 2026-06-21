package com.authservice.service;

import com.authservice.dto.request.CreatePresignedUrlRequest;
import com.authservice.dto.response.CreatePresignedUrlResponse;
import com.authservice.domain.entity.OAuthClient;
import com.authservice.domain.entity.PresignedRegistrationUrl;
import com.authservice.domain.repository.PresignedRegistrationUrlRepository;
import com.authservice.exception.InvalidPresignedTokenException;
import com.authservice.exception.RoleNotFoundException;
import com.authservice.exception.UnauthorizedClientAccessException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
@Transactional
public class PresignedUrlService {

    private final PresignedRegistrationUrlRepository presignedRegistrationUrlRepository;
    private final ClientService clientService;

    public CreatePresignedUrlResponse createPresignedUrl(String clientId,
                                                         CreatePresignedUrlRequest request,
                                                         UUID mauId) {
        log.info("Creating presigned URL for client: {}, role: {}, by MAU: {}", clientId, request.role(), mauId);

        OAuthClient client = clientService.validateMauOwnsClient(mauId, clientId);

        if (!client.isPresignedUrlEnabled()) {
            throw new UnauthorizedClientAccessException(
                    "Presigned URL creation is not enabled for client: " + clientId);
        }

        if (client.getDefinedRoles() == null || !client.getDefinedRoles().contains(request.role())) {
            throw new RoleNotFoundException(request.role(), clientId);
        }

        String token = UUID.randomUUID().toString();

        PresignedRegistrationUrl presignedUrl = PresignedRegistrationUrl.builder()
                .id(UUID.randomUUID())
                .token(token)
                .clientId(clientId)
                .role(request.role())
                .createdByMauId(mauId)
                .active(true)
                .createdAt(LocalDateTime.now())
                .build();

        presignedRegistrationUrlRepository.save(presignedUrl);

        String url = "/auth/register/presigned?token=" + token;
        log.info("Presigned URL created: token={}, client={}", token, clientId);

        return new CreatePresignedUrlResponse(url, request.role(), clientId);
    }

    public void deactivatePresignedUrl(String clientId, String token, UUID mauId) {
        log.info("Deactivating presigned URL: token={}, client={}, MAU={}", token, clientId, mauId);

        clientService.validateMauOwnsClient(mauId, clientId);

        PresignedRegistrationUrl presignedUrl = presignedRegistrationUrlRepository
                .findByTokenAndActiveTrue(token)
                .orElseThrow(() -> new InvalidPresignedTokenException(token));

        presignedUrl.setActive(false);
        presignedRegistrationUrlRepository.save(presignedUrl);

        log.info("Presigned URL deactivated: token={}", token);
    }
}
