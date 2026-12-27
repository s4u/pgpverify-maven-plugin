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

import java.time.Instant;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class KeyInfoTest {

    @ParameterizedTest
    @CsvSource(nullValues = "null", value = {
            "null, 2021-01-01T00:00:00Z, false",
            "2021-01-01T00:00:00Z, null, false",
            "2021-01-01T00:00:00Z, 2020-12-31T23:59:59Z, false",
            "2021-01-01T00:00:00Z, 2021-01-01T00:00:00Z, true",
            "2021-01-01T00:00:00Z, 2022-01-01T00:00:00Z, true"
    })
    void isExpiredAt(Instant expirationDate, Instant date, boolean expected) {
        KeyInfo keyInfo = KeyInfo.builder()
                .fingerprint(new KeyFingerprint("0x1234567890123456789012345678901234567890"))
                .expirationDate(expirationDate == null ? null : Date.from(expirationDate))
                .build();

        assertThat(keyInfo.isExpiredAt(date == null ? null : Date.from(date))).isEqualTo(expected);
    }
}
