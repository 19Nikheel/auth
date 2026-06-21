package com.authservice.dto.mapper;

import com.authservice.domain.entity.OAuthClient;
import com.authservice.dto.request.CreateClientRequest;
import com.authservice.dto.response.CreateClientResponse;
import org.mapstruct.*;

@Mapper(componentModel = "spring")
public interface ClientMapper {

    @Mapping(target = "id", ignore = true)
    @Mapping(target = "clientId", ignore = true)
    @Mapping(target = "clientSecret", ignore = true)
    @Mapping(target = "createdByMauId", ignore = true)
    @Mapping(target = "createdAt", ignore = true)
    OAuthClient fromCreateRequest(CreateClientRequest request);

    @Mapping(source = "client.clientId", target = "clientId")
    @Mapping(source = "plainSecret", target = "clientSecret")
    @Mapping(source = "client.name", target = "name")
    @Mapping(source = "client.refreshTokenRotation", target = "refreshTokenRotation")
    @Mapping(source = "client.reuseExpiryOnRotation", target = "reuseExpiryOnRotation")
    @Mapping(source = "message", target = "message")
    CreateClientResponse toCreateResponse(OAuthClient client, String plainSecret, String message);
}
