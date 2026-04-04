package io.getgroovd.authserver.bootstrap;

import io.getgroovd.authserver.enums.RoleName;
import io.getgroovd.authserver.io.entity.RoleEntity;
import io.getgroovd.authserver.io.repository.RoleRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NonNull;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Configuration;

/**
 * Composant d'initialisation exécuté automatiquement au démarrage de l'application.
 *
 * <p><strong>C'est quoi CommandLineRunner ?</strong><br>
 * {@link CommandLineRunner} est une interface Spring Boot dont la méthode {@link #run}
 * est appelée <strong>une seule fois</strong>, juste après que le contexte Spring
 * est complètement chargé. C'est l'endroit idéal pour insérer des données initiales
 * indispensables au fonctionnement de l'application.</p>
 *
 * <p><strong>Pourquoi initialiser les rôles ici ?</strong><br>
 * Les rôles ({@code ROLE_USER}, {@code ROLE_ADMIN}) doivent exister en base avant
 * que le premier utilisateur soit créé. Plutôt qu'un script SQL séparé, cette classe
 * crée les rôles manquants de façon idempotente (vérifie avant d'insérer).</p>
 *
 * <p><strong>Idempotence :</strong><br>
 * La logique "cherche → crée si absent" garantit que cette initialisation peut être
 * exécutée plusieurs fois sans créer de doublons — utile lors des redémarrages.</p>
 */
@Slf4j
@Configuration
@RequiredArgsConstructor
public class Initialization implements CommandLineRunner {

    private final RoleRepository roleRepository;

    /**
     * Initialise les rôles de l'application si ils n'existent pas encore en base.
     *
     * <p>Pour chaque rôle défini dans {@link RoleName}, vérifie s'il existe déjà.
     * S'il est absent, le crée. Cette opération est sûre à rejouer à chaque démarrage.</p>
     *
     * @param args arguments de la ligne de commande (non utilisés)
     */
    @Override
    public void run(String @NonNull ... args) {
        RoleEntity adminRole = roleRepository.findByRole(RoleName.ROLE_ADMIN)
                .orElse(null);
        if (adminRole == null) {
            adminRole = roleRepository.save(RoleEntity
                    .builder()
                    .role(RoleName.ROLE_ADMIN)
                    .build());
            log.info("Admin role created: {}", adminRole);
        }
        RoleEntity userRole = roleRepository.findByRole(RoleName.ROLE_USER)
                .orElse(null);

        if (userRole == null) {
            userRole = roleRepository.save(RoleEntity
                    .builder()
                    .role(RoleName.ROLE_USER)
                    .build());
            log.info("User role created: {}", userRole);
        }
    }
}
