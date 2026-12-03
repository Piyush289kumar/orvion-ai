package com.orvionai.engine.security;

import java.util.Date;
import java.util.List;

import javax.crypto.SecretKey;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.orvionai.engine.user.entity.User;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;

@Service
public class JwtService {

	private final SecretKey key;

	@Value("${jwt.issuer}")
	private String issuer;

	@Value("${jwt.access-expiration}")
	private long expiration;

	public JwtService(@Value("${jwt.secret}") String secret) {
		byte[] decoded = io.jsonwebtoken.io.Decoders.BASE64.decode(secret);
		this.key = Keys.hmacShaKeyFor(decoded);
	}

	public String generateAccessToken(User user) {

		Date now = new Date();
		Date expiry = new Date(now.getTime() + expiration);

		return Jwts.builder().subject(user.getId().toString()).issuer(issuer).issuedAt(now).expiration(expiry)
				.claim("email", user.getEmail()).claim("roles", List.of(user.getRole().name())).signWith(key).compact();
	}

	public Claims extractClaims(String token) {

		return Jwts.parser().verifyWith(key).requireIssuer(issuer).build().parseSignedClaims(token).getPayload();
	}

	public String extractUserId(String token) {
		return extractClaims(token).getSubject();
	}

	public boolean isTokenValid(String token) {

		try {
			extractClaims(token);
			return true;
		} catch (JwtException | IllegalArgumentException ex) {
			return false;
		}
	}

	public long getExpiration() {
		return expiration;
	}
}