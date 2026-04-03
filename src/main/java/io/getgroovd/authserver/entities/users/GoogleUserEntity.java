package io.getgroovd.authserver.entities.users;

import jakarta.persistence.*;
import lombok.*;
import org.springframework.security.oauth2.core.user.OAuth2User;

/**
 * Entité JPA représentant un utilisateur provisionné via Google OAuth2/OIDC.
 *
 * <p>Persistée dans la table {@code google_users} lors du premier login Google
 * par {@link io.getgroovd.authserver.federation.UserRepositoryOAuth2UserHandler}.
 * Chaque enregistrement correspond à un compte Google unique, identifié par son email.
 *
 * <p>Les attributs sont mappés depuis les claims OIDC Google :
 * <ul>
 *   <li>{@code email} ← {@code user.getName()} (attribut configuré : {@code email})</li>
 *   <li>{@code name} ← claim {@code name}</li>
 *   <li>{@code givenName} ← claim {@code given_name}</li>
 *   <li>{@code familyName} ← claim {@code family_name}</li>
 *   <li>{@code pictureUrl} ← claim {@code picture}</li>
 * </ul>
 */
@Entity
@Table(name = "google_users")
@Builder
@NoArgsConstructor @AllArgsConstructor
@Getter @Setter
public class GoogleUserEntity {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    private String email;
    private String name;
    private String givenName;
    private String familyName;
    private String pictureUrl;

    /**
     * Factory method : construit une entité Google depuis le principal OAuth2 retourné par Spring.
     *
     * @param user le principal OAuth2/OIDC reçu après authentification Google
     * @return une nouvelle entité prête à être persistée (sans {@code id})
     */
    public static GoogleUserEntity fromOauth2User(OAuth2User user){
        var attrs = user.getAttributes();
        return GoogleUserEntity.builder()
                .email(user.getName())
                .name(attrs.get("name") != null ? attrs.get("name").toString() : null)
                .givenName(attrs.get("given_name") != null ? attrs.get("given_name").toString() : null)
                .familyName(attrs.get("family_name") != null ? attrs.get("family_name").toString() : null)
                .pictureUrl(attrs.get("picture") != null ? attrs.get("picture").toString() : null)
                .build();
    }

    @Override
    public String toString() {
        return "GoogleUser{" +
                "id=" + id +
                ", email='" + email + '\'' +
                ", name='" + name + '\'' +
                ", givenName='" + givenName + '\'' +
                ", familyName='" + familyName + '\'' +
                ", pictureUrl='" + pictureUrl + '\'' +
                '}';
    }
}
