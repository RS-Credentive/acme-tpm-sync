package gov.dot.faa.ang.idms.acmetpm;

public class AcmeTpmException extends Exception{
    public AcmeTpmException(String message) {
        super(message);
    }

    public AcmeTpmException(String message, Throwable cause) {
        super(message, cause);
    }

}
