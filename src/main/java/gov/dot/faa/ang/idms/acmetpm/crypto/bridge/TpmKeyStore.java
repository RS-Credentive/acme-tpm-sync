package gov.dot.faa.ang.idms.acmetpm.crypto.bridge;

import module java.base;

import gov.dot.faa.ang.idms.acmetpm.AcmeTpmException;

public sealed interface TpmKeyStore permits CapiTpmKeystore, PkcsTpmKeyStore {
    public void initialize() throws AcmeTpmException;
    public KeyStore getJavaKeyStore() throws AcmeTpmException;
    public void addAlias(String alias) throws AcmeTpmException;

}
