package io.getgroovd.authserver.configs;

import org.modelmapper.ModelMapper;
import org.modelmapper.config.Configuration.AccessLevel;
import org.modelmapper.convention.MatchingStrategies;
import org.modelmapper.convention.NamingConventions;
import org.modelmapper.module.jsr310.Jsr310Module;
import org.modelmapper.module.jsr310.Jsr310ModuleConfig;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

/**
 * Configuration des beans utilitaires de l'application.
 *
 * <p>Centralise les beans partagés qui ne font pas partie de la configuration de sécurité :
 * <ul>
 *   <li>{@link PasswordEncoder} : BCrypt pour le hachage des mots de passe.</li>
 *   <li>{@link ModelMapper} : mapping objet-objet (Entity ↔ DTO) avec support JSR-310.</li>
 * </ul>
 */
@Configuration
public class AppBeanConfig {

    /**
     * Encodeur de mots de passe BCrypt.
     * <p>Utilisé pour hasher les mots de passe utilisateurs et les secrets clients OAuth2
     * avant persistance en base de données.
     *
     * @return encodeur BCrypt avec le facteur de coût par défaut (10)
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }

    /**
     * Mappeur objet-objet configuré pour le projet.
     * <p>Stratégie {@code STRICT} : les champs doivent correspondre exactement.
     * Module JSR-310 activé pour mapper {@link java.time.LocalDate} /
     * {@link java.time.LocalDateTime} en ISO format avec fuseau UTC.
     *
     * @return instance {@link ModelMapper} prête à l'emploi
     */
    @Bean
    public ModelMapper modelMapper() {
        ModelMapper modelMapper = new ModelMapper();
        Jsr310ModuleConfig config = Jsr310ModuleConfig.builder()
                .dateTimeFormatter(DateTimeFormatter.ISO_LOCAL_DATE_TIME)
                .dateFormatter(DateTimeFormatter.ISO_LOCAL_DATE)
                .zoneId(ZoneOffset.UTC)
                .build();

        modelMapper.getConfiguration()
                .setMatchingStrategy(MatchingStrategies.STRICT)
                .setPreferNestedProperties(false)
                .setFieldMatchingEnabled(true)
                .setSourceNamingConvention(NamingConventions.JAVABEANS_MUTATOR)
                .setFieldAccessLevel(AccessLevel.PRIVATE);
        modelMapper.registerModule(new Jsr310Module(config));

        return modelMapper;
    }
}
