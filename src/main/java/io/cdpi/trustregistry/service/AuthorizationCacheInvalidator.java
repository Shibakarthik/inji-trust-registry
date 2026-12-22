package io.cdpi.trustregistry.service;

import org.springframework.cache.Cache;
import org.springframework.cache.CacheManager;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/** Clears cached decisions only after a registry write transaction commits successfully. */
@Component
public class AuthorizationCacheInvalidator {
    private final CacheManager cacheManager;

    public AuthorizationCacheInvalidator(CacheManager cacheManager) {
        this.cacheManager = cacheManager;
    }

    public void invalidateAfterCommit() {
        Runnable clear = () -> {
            Cache cache = cacheManager.getCache("authorization-decisions");
            if (cache != null) {
                cache.clear();
            }
        };
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    clear.run();
                }
            });
        } else {
            clear.run();
        }
    }
}
