/*
 * Copyright 2020-2021 Slawomir Jaranowski
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.simplify4u.plugins.pgp;

import java.util.Collection;
import java.util.Date;

import lombok.Builder;
import lombok.NonNull;
import lombok.Value;

/**
 * Store information about used key.
 */
@Builder
@Value
public class KeyInfo {

    @NonNull
    KeyFingerprint fingerprint;

    KeyFingerprint master;

    Collection<String> uids;

    int version;
    int algorithm;

    int bits;

    Date date;

    Date expirationDate;

    boolean revoked;

    /**
     * Check if key was expired at given date.
     *
     * @param date a date to check, typically signature creation date
     * @return true if key was expired at given date
     */
    public boolean isExpiredAt(Date date) {
        return expirationDate != null && date != null && !date.before(expirationDate);
    }
}
