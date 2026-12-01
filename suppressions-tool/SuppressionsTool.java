///usr/bin/env jbang "$0" "$@" ; exit $?
//JAVA 17
//DEPS org.yaml:snakeyaml:2.3
//DEPS com.fasterxml.jackson.core:jackson-databind:2.18.2
//SOURCES src/main/java/org/wildfly/security/sca/suppressions/cli/Main.java
//SOURCES src/main/java/org/wildfly/security/sca/suppressions/converter/OwaspDcConverter.java
//SOURCES src/main/java/org/wildfly/security/sca/suppressions/converter/TrivyConverter.java
//SOURCES src/main/java/org/wildfly/security/sca/suppressions/drift/DriftChecker.java
//SOURCES src/main/java/org/wildfly/security/sca/suppressions/migration/OwaspDcMigrator.java
//SOURCES src/main/java/org/wildfly/security/sca/suppressions/model/PurlUtils.java
//SOURCES src/main/java/org/wildfly/security/sca/suppressions/model/Suppression.java
//SOURCES src/main/java/org/wildfly/security/sca/suppressions/resolver/SuppressionResolver.java
//SOURCES src/main/java/org/wildfly/security/sca/suppressions/validator/SuppressionValidator.java
//SOURCES src/main/java/org/wildfly/security/sca/suppressions/validator/ValidationResult.java

import org.wildfly.security.sca.suppressions.cli.Main;

public class SuppressionsTool {
    public static void main(String[] args) {
        Main.main(args);
    }
}
