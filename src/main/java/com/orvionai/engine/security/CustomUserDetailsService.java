package com.orvionai.engine.security;

import com.orvionai.engine.user.repository.UserRepository;

import lombok.RequiredArgsConstructor;

import org.springframework.security.core.userdetails.*;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {

	private final UserRepository userRepository;

	@Override
	public UserDetails loadUserByUsername(String email) {

		var user = userRepository.findByEmail(email).orElseThrow(() -> new UsernameNotFoundException("User not found"));

		return User.withUsername(user.getEmail()).password(user.getPassword()).authorities(user.getRole().name())
				.disabled(!user.isEnabled()).build();
	}
}