package io.playground.securitycore.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import io.playground.securitycore.core.AuthPrincipal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.security.Key;
import java.util.Arrays;
import java.util.List;

public class JwtAuthenticationFilter extends OncePerRequestFilter {
    @Value("${jwt.secret_key}")
    private String secretKey;
    @Value("${jwt.grant_type}")
    private String grantType;
    @Value("${jwt.device_id_claim}")
    private String deviceIdClaim;
    @Value("${jwt.authorities_claim}")
    private String authoritiesClaim;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain) throws ServletException, IOException {
        String path = request.getRequestURI();
        if (path.startsWith("/static")) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = extractToken(request);
        if (token == null) {
            filterChain.doFilter(request, response);
            return;
        }

        try {
            SecurityContextHolder.getContext()
                    .setAuthentication(getAuthentication(token));
        } catch (Exception e) {
            SecurityContextHolder.clearContext();
        } finally {
            filterChain.doFilter(request, response);
        }
    }

    private String extractToken(HttpServletRequest request) {
        String bearerToken = request.getHeader(HttpHeaders.AUTHORIZATION);
        String prefix = grantType + " ";

        if (StringUtils.hasText(bearerToken) && bearerToken.startsWith(prefix))
            return bearerToken.substring(prefix.length());

        return null;
    }

    private Authentication getAuthentication(String token) {
        Claims claims = parseClaims(token);

        String userId = claims.getSubject();
        String deviceId = (String) claims.get(deviceIdClaim);
        String authoritiesString = (String) claims.get(authoritiesClaim);

        return new UsernamePasswordAuthenticationToken(
                AuthPrincipal.of(userId, deviceId),
                null,
                authoritiesString == null
                        ? List.of()
                        : Arrays.stream(authoritiesString.split(","))
                            .map(SimpleGrantedAuthority::new)
                            .toList()
        );
    }

    private Claims parseClaims(String token) {
        Key key = Keys.hmacShaKeyFor(
                Decoders.BASE64.decode(secretKey)
        );

        try {
            return Jwts.parserBuilder()
                    .setSigningKey(key).build()
                    .parseClaimsJws(token).getBody();
        } catch (ExpiredJwtException expiredJwtException) {
            return expiredJwtException.getClaims();
        } catch (Exception e) {
            throw e;
        }
    }
}
