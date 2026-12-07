package com.keyforge.adminsetting.repo;

import com.keyforge.adminsetting.model.UserAccount;
import java.util.List;
import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;

public interface UserAccountRepository extends JpaRepository<UserAccount, Long> {

    Optional<UserAccount> findByEmailIgnoreCase(String email);

    boolean existsByEmailIgnoreCase(String email);

    List<UserAccount> findByEmailContainingIgnoreCaseOrderByEmailAsc(String email);

    List<UserAccount> findAllByOrderByEmailAsc();
}
