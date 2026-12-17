-- =====================================================================
-- 01_create_database_and_encryption.sql
-- Creates the SRMS database and builds the 3-tier SQL Server encryption
-- hierarchy: Database Master Key -> Certificate -> AES-256 Symmetric Key
-- =====================================================================

USE master;
GO

REVERT;
GO

IF DB_ID(N'SRMS') IS NOT NULL
BEGIN
    ALTER DATABASE SRMS
    SET SINGLE_USER
    WITH ROLLBACK IMMEDIATE;

    DROP DATABASE SRMS;
END;
GO

CREATE DATABASE SRMS;
GO

USE SRMS;
GO

-- 1. Database Master Key (DMK)
IF NOT EXISTS (
    SELECT 1 FROM sys.symmetric_keys
    WHERE name = N'##MS_DatabaseMasterKey##'
)
BEGIN
    CREATE MASTER KEY
    ENCRYPTION BY PASSWORD = 'SRMS_MasterKey@2026!';
END;
GO

-- 2. Certificate protected by DMK
IF NOT EXISTS (
    SELECT 1 FROM sys.certificates
    WHERE name = N'SRMS_Cert'
)
BEGIN
    CREATE CERTIFICATE SRMS_Cert
    WITH SUBJECT = 'Certificate for SRMS AES-256 Data Encryption';
END;
GO

-- 3. AES-256 Symmetric Key protected by Certificate
IF NOT EXISTS (
    SELECT 1 FROM sys.symmetric_keys
    WHERE name = N'SRMS_AES_Key'
)
BEGIN
    CREATE SYMMETRIC KEY SRMS_AES_Key
    WITH ALGORITHM = AES_256
    ENCRYPTION BY CERTIFICATE SRMS_Cert;
END;
GO
