package cn.fengin.groovy.spring.web;

import cn.fengin.groovy.spring.autoconfigure.GroovyEngineProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Configuration;
import org.springframework.util.StringUtils;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import javax.annotation.Resource;

/**
 * Groovy Engine Web 配置
 * <p>
 * 注册鉴权拦截器和 CORS 配置，确保 Web IDE / Desktop IDE 能跨域访问。
 *
 * @author 凌封 (https://aibook.ren)
 */
@Configuration
public class GroovyWebConfig implements WebMvcConfigurer {

    private static final Logger log = LoggerFactory.getLogger(GroovyWebConfig.class);

    @Resource
    private GroovyScriptAuthInterceptor authInterceptor;

    @Resource
    private GroovyEngineProperties properties;

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(authInterceptor)
                .addPathPatterns("/api/groovy/script/**");
    }

    @Override
    public void addCorsMappings(CorsRegistry registry) {
        String allowedOrigins = properties.getManage().getCorsAllowedOrigins();
        if (StringUtils.hasText(allowedOrigins)) {
            String[] origins = allowedOrigins.split(",");
            registry.addMapping("/api/groovy/**")
                    .allowedOrigins(origins)
                    .allowedMethods("GET", "POST", "PUT", "DELETE", "OPTIONS")
                    .allowedHeaders("*")
                    .allowCredentials(true);
            log.info("CORS configured with allowed origins: {}", allowedOrigins);
        } else {
            // No credentials when using wildcard origin — safe default
            registry.addMapping("/api/groovy/**")
                    .allowedOriginPatterns("*")
                    .allowedMethods("GET", "POST", "PUT", "DELETE", "OPTIONS")
                    .allowedHeaders("*")
                    .allowCredentials(false);
            log.warn("CORS: no allowed origins configured (groovy.engine.manage.cors-allowed-origins), "
                    + "using wildcard without credentials. Configure explicit origins for production.");
        }
    }
}
