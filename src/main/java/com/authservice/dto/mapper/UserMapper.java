package com.authservice.dto.mapper;

import com.authservice.domain.entity.User;
import com.authservice.dto.request.MauRegistrationRequest;
import com.authservice.dto.request.StandardRegistrationRequest;
import com.authservice.dto.response.RegistrationResponse;
import org.mapstruct.*;

@Mapper(componentModel = "spring")
public interface UserMapper {

    @Mapping(target = "id", ignore = true)
    @Mapping(target = "password", ignore = true) // encoded separately
    @Mapping(target = "type", constant = "TYPE_MAU")
    @Mapping(target = "allowedClientId", ignore = true)
    @Mapping(target = "forcePasswordChange", constant = "false")
    @Mapping(target = "enabled", constant = "true")
    @Mapping(target = "createdAt", ignore = true)
    User fromMauRegistration(MauRegistrationRequest request);

    @Mapping(target = "id", ignore = true)
    @Mapping(target = "password", ignore = true)
    @Mapping(target = "phone", ignore = true)
    @Mapping(target = "altPhone", ignore = true)
    @Mapping(target = "type", constant = "TYPE_STANDARD")
    @Mapping(target = "allowedClientId", ignore = true)
    @Mapping(target = "forcePasswordChange", constant = "false")
    @Mapping(target = "enabled", constant = "true")
    @Mapping(target = "createdAt", ignore = true)
    User fromStandardRegistration(StandardRegistrationRequest request);

    @Mapping(source = "user.id", target = "userId")
    @Mapping(source = "user.username", target = "username")
    @Mapping(source = "message", target = "message")
    RegistrationResponse toRegistrationResponse(User user, String message);
}
