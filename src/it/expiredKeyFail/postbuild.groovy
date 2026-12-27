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
def buildLog = new File( basedir, 'build.log' ).text

assert buildLog.contains('[ERROR] test.expired:signed-after-expiration:pom:1.0 PGP key KeyId: 0xA8B73B964C9ED900525B134F263DB029D90DC4E1 expired at ')
assert buildLog.contains('test.expired:signed-after-expiration:1.0 = 0xA8B73B964C9ED900525B134F263DB029D90DC4E1, expiredKey')
assert buildLog.contains('[INFO] test.expired:signed-before-expiration:pom:1.0 PGP Signature OK')
assert buildLog.contains('BUILD FAILURE')
