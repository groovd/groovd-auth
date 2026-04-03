package io.getgroovd.authserver.configs;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Configuration Spring MVC — gestion des ressources statiques.
 *
 * <p>Enregistre un handler explicite pour {@code /assets/**} pointant vers
 * {@code classpath:/assets/}, car Spring Boot ne sert par défaut que les
 * dossiers {@code static/}, {@code public/}, {@code resources/} et
 * {@code META-INF/resources/} à la racine du classpath.
 */
@Configuration
public class WebMvcConfig implements WebMvcConfigurer {

    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        registry.addResourceHandler("/assets/**")
                .addResourceLocations("classpath:/assets/");
    }
}
