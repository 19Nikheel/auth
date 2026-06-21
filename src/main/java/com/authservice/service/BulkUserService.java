package com.authservice.service;

import com.authservice.dto.request.BulkExternalApiRequest;
import com.authservice.dto.request.ClientUserRegistrationRequest;
import com.authservice.dto.response.BulkRegistrationResponse;
import com.authservice.dto.response.RegistrationResponse;
import com.authservice.domain.entity.OAuthClient;
import com.authservice.domain.entity.User;
import com.authservice.domain.entity.UserClientRole;
import com.authservice.domain.enums.UserType;
import com.authservice.dto.external.ExternalUserRecord;
import com.authservice.domain.repository.OAuthClientRepository;
import com.authservice.domain.repository.UserClientRoleRepository;
import com.authservice.domain.repository.UserRepository;
import com.authservice.exception.RoleNotFoundException;
import com.authservice.exception.UsernameAlreadyExistsException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.poi.ss.usermodel.Cell;
import org.apache.poi.ss.usermodel.CellType;
import org.apache.poi.ss.usermodel.Row;
import org.apache.poi.ss.usermodel.Sheet;
import org.apache.poi.ss.usermodel.Workbook;
import org.apache.poi.ss.usermodel.WorkbookFactory;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.reactive.function.client.WebClient;

import java.io.IOException;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

@Service
@RequiredArgsConstructor
@Slf4j
@Transactional
public class BulkUserService {

    private final UserRepository userRepository;
    private final UserClientRoleRepository userClientRoleRepository;
    private final OAuthClientRepository oAuthClientRepository;
    private final ClientService clientService;
    private final PasswordEncoder passwordEncoder;
    private final WebClient webClient;

    private enum ProcessResult {
        SUCCESS, SKIPPED, ERROR
    }

    public RegistrationResponse registerSingleClientUser(String clientId,
                                                          ClientUserRegistrationRequest request,
                                                          UUID mauId) {
        log.info("Registering single client user: {} for client: {}", request.username(), clientId);

        OAuthClient client = clientService.validateMauOwnsClient(mauId, clientId);

        if (client.getDefinedRoles() == null || !client.getDefinedRoles().contains(request.role())) {
            throw new RoleNotFoundException(request.role(), clientId);
        }

        Optional<User> existingUser = userRepository.findByUsername(request.username());

        if (existingUser.isPresent()) {
            User user = existingUser.get();
            boolean alreadyHasRole = userClientRoleRepository.existsByUserIdAndClientId(user.getId(), clientId);
            if (alreadyHasRole) {
                throw new UsernameAlreadyExistsException(
                        request.username() + " already has a role for client " + clientId);
            }
            addUserClientRole(user.getId(), clientId, request.role());
            log.info("Added role {} to existing user {} for client {}", request.role(), request.username(), clientId);
            return new RegistrationResponse(user.getId(), user.getUsername(), "Role added to existing user");
        }

        User newUser = User.builder()
                .id(UUID.randomUUID())
                .username(request.username())
                .password(passwordEncoder.encode(request.password()))
                .type(UserType.TYPE_CLIENT_ONLY)
                .allowedClientId(clientId)
                .forcePasswordChange(true)
                .enabled(true)
                .createdAt(LocalDateTime.now())
                .build();
        newUser = userRepository.save(newUser);

        addUserClientRole(newUser.getId(), clientId, request.role());
        log.info("Created client-only user {} with role {} for client {}", request.username(), request.role(), clientId);

        return new RegistrationResponse(newUser.getId(), newUser.getUsername(), "User registered successfully");
    }

    public BulkRegistrationResponse bulkRegisterFromExcel(String clientId,
                                                           MultipartFile file,
                                                           UUID mauId) {
        log.info("Bulk registering users from Excel for client: {}", clientId);

        OAuthClient client = clientService.validateMauOwnsClient(mauId, clientId);

        int success = 0;
        int skipped = 0;
        List<BulkRegistrationResponse.BulkError> errors = new ArrayList<>();

        try (Workbook workbook = WorkbookFactory.create(file.getInputStream())) {
            Sheet sheet = workbook.getSheetAt(0);
            int rowIndex = 0;

            for (Row row : sheet) {
                rowIndex++;
                // Skip header row
                if (rowIndex == 1) {
                    continue;
                }

                try {
                    String username = getCellStringValue(row.getCell(0));
                    String password = getCellStringValue(row.getCell(1));
                    String role = getCellStringValue(row.getCell(2));

                    if (username == null || username.isBlank()) {
                        errors.add(new BulkRegistrationResponse.BulkError(rowIndex, "Username is empty"));
                        continue;
                    }
                    if (password == null || password.isBlank()) {
                        errors.add(new BulkRegistrationResponse.BulkError(rowIndex, "Password is empty"));
                        continue;
                    }
                    if (role == null || role.isBlank()) {
                        errors.add(new BulkRegistrationResponse.BulkError(rowIndex, "Role is empty"));
                        continue;
                    }

                    ProcessResult result = processUserRow(clientId, username, password, role, client);
                    switch (result) {
                        case SUCCESS -> success++;
                        case SKIPPED -> skipped++;
                        case ERROR -> errors.add(new BulkRegistrationResponse.BulkError(rowIndex, "Processing error"));
                    }
                } catch (Exception ex) {
                    log.warn("Error processing row {}: {}", rowIndex, ex.getMessage());
                    errors.add(new BulkRegistrationResponse.BulkError(rowIndex, ex.getMessage()));
                }
            }
        } catch (IOException ex) {
            log.error("Failed to read Excel file: {}", ex.getMessage(), ex);
            throw new IllegalArgumentException("Failed to read Excel file: " + ex.getMessage());
        }

        log.info("Bulk Excel registration complete: success={}, skipped={}, errors={}",
                success, skipped, errors.size());
        return new BulkRegistrationResponse(success, skipped, errors);
    }

    public BulkRegistrationResponse bulkRegisterFromExternalApi(String clientId,
                                                                 BulkExternalApiRequest request,
                                                                 UUID mauId) {
        log.info("Bulk registering users from external API for client: {}", clientId);

        OAuthClient client = clientService.validateMauOwnsClient(mauId, clientId);

        List<ExternalUserRecord> users = webClient.get()
                .uri(request.externalApiUrl())
                .header("X-Api-Key", request.externalApiKey())
                .retrieve()
                .bodyToFlux(ExternalUserRecord.class)
                .collectList()
                .block();

        int success = 0;
        int skipped = 0;
        List<BulkRegistrationResponse.BulkError> errors = new ArrayList<>();

        if (users != null) {
            int rowIndex = 0;
            for (ExternalUserRecord user : users) {
                rowIndex++;
                try {
                    String role = (user.role() != null && !user.role().isBlank())
                            ? user.role()
                            : request.defaultRole();

                    ProcessResult result = processUserRow(clientId, user.username(), user.password(), role, client);
                    switch (result) {
                        case SUCCESS -> success++;
                        case SKIPPED -> skipped++;
                        case ERROR -> errors.add(new BulkRegistrationResponse.BulkError(rowIndex, "Processing error"));
                    }
                } catch (Exception ex) {
                    log.warn("Error processing external user row {}: {}", rowIndex, ex.getMessage());
                    errors.add(new BulkRegistrationResponse.BulkError(rowIndex, ex.getMessage()));
                }
            }
        }

        log.info("Bulk external API registration complete: success={}, skipped={}, errors={}",
                success, skipped, errors.size());
        return new BulkRegistrationResponse(success, skipped, errors);
    }

    private ProcessResult processUserRow(String clientId, String username, String password,
                                         String role, OAuthClient client) {
        if (client.getDefinedRoles() == null || !client.getDefinedRoles().contains(role)) {
            throw new RoleNotFoundException(role, clientId);
        }

        Optional<User> existingUser = userRepository.findByUsername(username);

        if (existingUser.isPresent()) {
            User user = existingUser.get();
            boolean alreadyHasRole = userClientRoleRepository.existsByUserIdAndClientId(user.getId(), clientId);
            if (alreadyHasRole) {
                log.debug("User {} already has role for client {}, skipping", username, clientId);
                return ProcessResult.SKIPPED;
            }
            addUserClientRole(user.getId(), clientId, role);
            log.debug("Added role {} to existing user {} for client {}", role, username, clientId);
            return ProcessResult.SUCCESS;
        }

        User newUser = User.builder()
                .id(UUID.randomUUID())
                .username(username)
                .password(passwordEncoder.encode(password))
                .type(UserType.TYPE_CLIENT_ONLY)
                .allowedClientId(clientId)
                .forcePasswordChange(true)
                .enabled(true)
                .createdAt(LocalDateTime.now())
                .build();
        userRepository.save(newUser);

        addUserClientRole(newUser.getId(), clientId, role);
        log.debug("Created client-only user {} with role {} for client {}", username, role, clientId);
        return ProcessResult.SUCCESS;
    }

    private void addUserClientRole(UUID userId, String clientId, String role) {
        UserClientRole userClientRole = UserClientRole.builder()
                .id(UUID.randomUUID())
                .userId(userId)
                .clientId(clientId)
                .role(role)
                .build();
        userClientRoleRepository.save(userClientRole);
    }

    private String getCellStringValue(Cell cell) {
        if (cell == null) {
            return null;
        }
        if (cell.getCellType() == CellType.STRING) {
            return cell.getStringCellValue().trim();
        }
        if (cell.getCellType() == CellType.NUMERIC) {
            return String.valueOf((long) cell.getNumericCellValue());
        }
        return null;
    }
}
