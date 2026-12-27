/*
 * Copyright 2021 Slawomir Jaranowski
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
package org.simplify4u.plugins;

import java.io.IOException;
import java.util.Collections;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;
import static org.simplify4u.plugins.TestUtils.aSignatureCheckResultBuilder;

import org.apache.maven.artifact.Artifact;
import org.apache.maven.execution.MavenSession;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.MojoFailureException;
import org.apache.maven.repository.RepositorySystem;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.simplify4u.plugins.keyserver.PGPKeysCache;
import org.simplify4u.plugins.pgp.KeyFingerprint;
import org.simplify4u.plugins.pgp.KeyInfo;
import org.simplify4u.plugins.pgp.SignatureCheckResult;
import org.simplify4u.plugins.pgp.SignatureStatus;
import org.simplify4u.plugins.pgp.SignatureUtils;
import org.junit.jupiter.api.Test;

@ExtendWith(MockitoExtension.class)
public class ShowMojoTest {

    @Mock
    private ArtifactResolver artifactResolver;

    @Mock
    private PGPKeysCache pgpKeysCache;

    @Mock
    private SignatureUtils signatureUtils;

    @Mock
    private RepositorySystem repositorySystem;

    @Mock
    private MavenSession session;

    @InjectMocks
    private ShowMojo mojo;

    @Test
    void shouldReturnMojoName() {
        assertThat(mojo.getMojoName()).isEqualTo(ShowMojo.MOJO_NAME);
    }

    public static String[] invalidArtifactNames() {
        return new String[] {null, "test", "test:test", "test:test:1.0:type:class:class"};
    }

    @ParameterizedTest
    @MethodSource("invalidArtifactNames")
    void shouldThrowExceptionForInvalidArtifact(String artifact) {

        //given
        mojo.setArtifact(artifact);

        // when, then
        assertThatThrownBy(() -> mojo.execute())
                .isExactlyInstanceOf(PGPMojoException.class)
                .hasRootCause(null)
                .hasMessage("The parameters 'artifact' is miss or in invalid format"
                        + " - groupId:artifactId:version[:packaging[:classifier]]");
    }

    @Test
    void shouldProcessArtifact() throws MojoFailureException, MojoExecutionException, IOException {

        Artifact artifact = TestArtifactBuilder.testArtifact().build();
        Artifact artifactAsc = TestArtifactBuilder.testArtifact().packaging("jar.asc").build();

        //given
        mojo.setArtifact("groupId:artifactId:1.0.0:war");

        when(repositorySystem.createArtifactWithClassifier(anyString(), anyString(), anyString(), anyString(),
                isNull())).thenReturn(artifact);
        when(artifactResolver.resolveSignatures(anyCollection())).thenReturn(
                Collections.singletonMap(artifact, artifactAsc));

        SignatureCheckResult signatureCheckResult = aSignatureCheckResultBuilder()
                .status(SignatureStatus.SIGNATURE_VALID)
                .build();

        when(signatureUtils.checkSignature(any(), any(), any())).thenReturn(signatureCheckResult);

        // when
        mojo.execute();

        // then
        verify(repositorySystem).createArtifactWithClassifier("groupId", "artifactId", "1.0.0", "war", null);
        verify(artifactResolver).resolveArtifact(artifact, false);
        verify(artifactResolver).resolveSignatures(anyCollection());

        verify(signatureUtils).checkSignature(artifact, artifactAsc, pgpKeysCache);
        verify(signatureUtils, times(2)).keyAlgorithmName(anyInt());
        verify(signatureUtils).digestName(anyInt());

        verify(pgpKeysCache).init(any(), any());

        verifyNoMoreInteractions(artifactResolver, pgpKeysCache, signatureUtils, repositorySystem);
    }

    @Test
    void shouldProcessArtifactWithKeyExpirationDate() throws MojoFailureException, MojoExecutionException,
            IOException {

        Artifact artifact = TestArtifactBuilder.testArtifact().build();
        Artifact artifactAsc = TestArtifactBuilder.testArtifact().packaging("jar.asc").build();

        //given
        mojo.setArtifact("groupId:artifactId:1.0.0:war");

        when(repositorySystem.createArtifactWithClassifier(anyString(), anyString(), anyString(), anyString(),
                isNull())).thenReturn(artifact);
        when(artifactResolver.resolveSignatures(anyCollection())).thenReturn(
                Collections.singletonMap(artifact, artifactAsc));

        SignatureCheckResult signatureCheckResult = aSignatureCheckResultBuilder()
                .key(KeyInfo.builder()
                        .fingerprint(new KeyFingerprint("0x12345678901234567890"))
                        .date(new Date())
                        .expirationDate(new Date())
                        .build())
                .status(SignatureStatus.SIGNATURE_VALID)
                .build();

        when(signatureUtils.checkSignature(any(), any(), any())).thenReturn(signatureCheckResult);

        // when
        mojo.execute();

        // then
        verify(signatureUtils).checkSignature(artifact, artifactAsc, pgpKeysCache);
        verify(signatureUtils, times(2)).keyAlgorithmName(anyInt());
        verify(signatureUtils).digestName(anyInt());
    }

    @Test
    void shouldProcessArtifactWithPom() throws MojoFailureException, MojoExecutionException, IOException {

        Artifact artifact = TestArtifactBuilder.testArtifact().build();

        //given
        mojo.setArtifact("groupId:artifactId:1.0.0:war");
        mojo.setShowPom(true);

        when(repositorySystem.createArtifactWithClassifier(anyString(), anyString(), anyString(), anyString(),
                isNull()))
                .thenReturn(artifact);

        // when
        mojo.execute();

        // then
        verify(repositorySystem).createArtifactWithClassifier("groupId", "artifactId", "1.0.0", "war", null);
        verify(artifactResolver).resolveArtifact(artifact, true);
        verify(artifactResolver).resolveSignatures(anyCollection());

        verify(pgpKeysCache).init(any(), any());

        verifyNoMoreInteractions(artifactResolver, pgpKeysCache, signatureUtils, repositorySystem);
    }

    @Test
    void shouldFailForNotResolvedArtifact() throws IOException {

        Artifact artifact = TestArtifactBuilder.testArtifact().notResolved().build();
        Artifact artifactAsc = TestArtifactBuilder.testArtifact().packaging("jar.asc").build();

        //given
        mojo.setArtifact("groupId:artifactId:1.0.0:war");

        when(repositorySystem.createArtifactWithClassifier(anyString(), anyString(), anyString(), anyString(),
                isNull()))
                .thenReturn(artifact);

        when(artifactResolver.resolveSignatures(anyCollection()))
                .thenReturn(Collections.singletonMap(artifact, artifactAsc));

        SignatureCheckResult signatureCheckResult = aSignatureCheckResultBuilder()
                .status(SignatureStatus.ARTIFACT_NOT_RESOLVED)
                .build();

        when(signatureUtils.checkSignature(any(), any(), any())).thenReturn(signatureCheckResult);

        // when
        assertThatThrownBy(() -> mojo.execute())
                .isExactlyInstanceOf(PGPMojoException.class)
                .hasMessage("Some of artifact can't be checked");

        // then
        verify(repositorySystem).createArtifactWithClassifier("groupId", "artifactId", "1.0.0", "war", null);
        verify(artifactResolver).resolveArtifact(artifact, false);
        verify(artifactResolver).resolveSignatures(anyCollection());

        verify(signatureUtils, times(2)).keyAlgorithmName(anyInt());
        verify(signatureUtils).digestName(anyInt());

        verify(pgpKeysCache).init(any(), any());

        verifyNoMoreInteractions(artifactResolver, pgpKeysCache, signatureUtils, repositorySystem);
    }

    @Test
    void shouldFailForNotResolvedSignature() throws IOException {

        Artifact artifact = TestArtifactBuilder.testArtifact().build();
        Artifact artifactAsc = TestArtifactBuilder.testArtifact().packaging("jar.asc").build();

        //given
        mojo.setArtifact("groupId:artifactId:1.0.0:war");

        when(repositorySystem.createArtifactWithClassifier(anyString(), anyString(), anyString(), anyString(),
                isNull()))
                .thenReturn(artifact);

        when(artifactResolver.resolveSignatures(anyCollection()))
                .thenReturn(Collections.singletonMap(artifact, artifactAsc));

        SignatureCheckResult signatureCheckResult = aSignatureCheckResultBuilder()
                .signature(null)
                .status(SignatureStatus.SIGNATURE_NOT_RESOLVED)
                .build();

        when(signatureUtils.checkSignature(any(), any(), any())).thenReturn(signatureCheckResult);

        // when
        assertThatThrownBy(() -> mojo.execute())
                .isExactlyInstanceOf(PGPMojoException.class)
                .hasMessage("Some of artifact can't be checked");

        // then
        verify(repositorySystem).createArtifactWithClassifier("groupId", "artifactId", "1.0.0", "war", null);
        verify(artifactResolver).resolveArtifact(artifact, false);
        verify(artifactResolver).resolveSignatures(anyCollection());

        verify(signatureUtils).keyAlgorithmName(anyInt());

        verify(pgpKeysCache).init(any(), any());

        verifyNoMoreInteractions(artifactResolver, pgpKeysCache, signatureUtils, repositorySystem);
    }

}
