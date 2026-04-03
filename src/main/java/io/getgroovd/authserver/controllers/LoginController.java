package io.getgroovd.authserver.controllers;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;

/**
 * Contrôleur Thymeleaf pour les pages de login et logout.
 *
 * <p>Sert les vues de la page de connexion personnalisée ({@code login.html})
 * et de la page de déconnexion ({@code logout.html}) définies dans
 * {@code src/main/resources/templates/}.
 *
 * <p>Le logout (POST {@code /logout}) est géré directement par le {@code LogoutFilter}
 * de Spring Security, configuré dans {@code SecurityConfig#defaultWebSecurityFilterChain}.
 */
@Controller
public class LoginController {

    /**
     * Affiche la page de login personnalisée.
     * <p>Configurée comme {@code loginPage("/login")} dans {@code SecurityConfig},
     * cette page prend en charge le form-login standard et les boutons de connexion
     * fédérée (Google, Facebook).
     *
     * @return nom de la vue Thymeleaf {@code login}
     */
    @GetMapping("/login")
    public String login() {
        return "login";
    }

    /**
     * Affiche la page de confirmation de déconnexion.
     *
     * @return nom de la vue Thymeleaf {@code logout}
     */
    @GetMapping("/logout")
    public String logout() {
        return "logout";
    }


    @PostMapping("/logout")
    public String logoutSuccessful(HttpSecurity http) {
        http.logout(logout ->
                logout.deleteCookies("JSESSIONID")
                        .invalidateHttpSession(true)
                        .clearAuthentication(true));
        return "login?logout";
    }

}
