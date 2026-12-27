/*
 * Copyright 2026 Slawomir Jaranowski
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
package org.simplify4u.plugins.keysmap;

import lombok.EqualsAndHashCode;

/**
 * Special key value.
 * <p>
 * Given artifact pattern can be signed by key which was expired at signature creation time.
 */
@EqualsAndHashCode
class KeyItemExpiredKey implements KeyItem {

    public static final String DESC = "expiredKey";

    @Override
    public boolean isExpiredKey() {
        return true;
    }

    @Override
    public String toString() {
        return DESC;
    }
}
