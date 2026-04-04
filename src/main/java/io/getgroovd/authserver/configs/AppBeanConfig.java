package io.getgroovd.authserver.configs;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * Configuration des beans partagés de l'application.
 *
 * <p>Cette classe regroupe les beans Spring qui n'appartiennent pas à une couche
 * spécifique (pas purement sécurité, pas purement persistance) mais qui sont
 * nécessaires à plusieurs composants.</p>
 */
@Configuration
public class AppBeanConfig {

    /**
     * Fournit l'encodeur de mots de passe BCrypt utilisé dans toute l'application.
     *
     * <p><strong>C'est quoi BCrypt ?</strong><br>
     * BCrypt est un algorithme de hashage conçu spécifiquement pour les mots de passe.
     * Contrairement à MD5 ou SHA-256, BCrypt est intentionnellement lent et inclut
     * un "sel" (salt) aléatoire pour se protéger contre les attaques par dictionnaire
     * et rainbow tables.</p>
     *
     * <p><strong>Comment ça fonctionne :</strong></p>
     * <ul>
     *   <li>À la création d'un utilisateur : {@code encoder.encode("monMotDePasse")}
     *       → produit {@code $2a$10$...} (hash unique même pour le même mot de passe)</li>
     *   <li>À l'authentification : {@code encoder.matches("monMotDePasse", hashStocké)}
     *       → Spring Security appelle ça automatiquement</li>
     * </ul>
     *
     * <p><strong>Pourquoi ce bean est déclaré ici et pas dans SecurityConfig ?</strong><br>
     * Le {@link PasswordEncoder} est utilisé à la fois dans {@code SecurityConfig}
     * (pour encoder le secret du client OAuth2) et dans {@code UserDetailsServiceImpl}
     * (pour encoder les mots de passe utilisateurs). Le déclarer ici évite une
     * dépendance circulaire entre les deux configurations.</p>
     *
     * @return un encodeur BCrypt avec le coût par défaut (10 rounds)
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
