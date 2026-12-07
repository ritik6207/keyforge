package com.keyforge.adminsetting.security;

import com.keyforge.adminsetting.model.UserAccount;
import com.keyforge.adminsetting.repo.UserAccountRepository;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

@Service
public class CustomUserDetailsService implements UserDetailsService {

    private final UserAccountRepository repository;

    public CustomUserDetailsService(UserAccountRepository repository) {
        this.repository = repository;
    }

    @Override
    public UserDetails loadUserByUsername(String email) throws UsernameNotFoundException {
        UserAccount account = repository.findByEmailIgnoreCase(UserAccount.normalizeEmail(email))
                .orElseThrow(() -> new UsernameNotFoundException("User not found"));
        return new UserPrincipal(account);
    }
}
