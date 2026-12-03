package com.orvionai.engine.security;

import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import com.orvionai.engine.user.repository.UserRepository;

import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class CustomUserDetailsService implements UserDetailsService {

	private final UserRepository userRepository = null;

	@Override
	public UserDetails loadUserByUsername(String email) {

		var user = userRepository.findByEmail(email).orElseThrow(() -> new UsernameNotFoundException("User not found"));

		return User.withUsername(user.getEmail()).password(user.getPassword()).authorities(user.getRole().name())
				.disabled(!user.isEnabled()).build();
	}
}