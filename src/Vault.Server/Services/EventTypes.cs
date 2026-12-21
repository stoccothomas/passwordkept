// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

namespace Vault.Server.Services;

/// <summary>Kinds of log events. The numbers below 9000 are those the Bitwarden apps send and show.</summary>
public static class EventTypes
{
    public const int UserLoggedIn = 1000, UserChangedPassword = 1001, UserFailedLogIn = 1005;
    public const int CipherCreated = 1100, CipherUpdated = 1101, CipherDeleted = 1102, CipherAttachmentCreated = 1103,
        CipherClientViewed = 1107, CipherClientToggledPasswordVisible = 1108, CipherClientToggledHiddenFieldVisible = 1109,
        CipherClientToggledCardCodeVisible = 1110, CipherClientCopiedPassword = 1111, CipherClientCopiedHiddenField = 1112,
        CipherClientCopiedCardCode = 1113, CipherClientAutofilled = 1114, CipherSoftDeleted = 1115, CipherRestored = 1116;
    public const int CollectionCreated = 1300, CollectionUpdated = 1301, CollectionDeleted = 1302;
    public const int OrgUserInvited = 1500, OrgUserConfirmed = 1501, OrgUserUpdated = 1502, OrgUserRemoved = 1503,
        ResetPasswordEnroll = 1506, ResetPasswordWithdraw = 1507, AdminResetPassword = 1508;
    public const int OrganizationUpdated = 1600;
    public const int PolicyUpdated = 1700;
    // Passwordkept
    public const int ItemFetched = 9001, RateLimited = 9002, BulkAccessAlert = 9003, AccountLocked = 9004, InvitationCreated = 9005, UserDeleted = 9006, ServerSettingChanged = 9007,
        UserDisabled = 9008, UserEnabled = 9009, ConsoleLoggedIn = 9010, ConsoleFailedLogIn = 9011, InvitationCodesWrong = 9012, OrgUserJoined = 9013, InvitationDeleted = 9014;

    public static string Describe(int type) => type switch
    {
        UserLoggedIn => "accesso",
        UserChangedPassword => "ha cambiato la password principale",
        UserFailedLogIn => "accesso negato: password errata",
        CipherCreated => "ha creato un elemento",
        CipherUpdated => "ha modificato un elemento",
        CipherDeleted => "ha eliminato un elemento",
        CipherSoftDeleted => "ha spostato un elemento nel cestino",
        CipherRestored => "ha ripristinato un elemento",
        CipherClientViewed => "ha visto un elemento",
        CipherClientToggledPasswordVisible => "ha mostrato una password",
        CipherClientCopiedPassword => "ha copiato una password",
        CipherClientAutofilled => "ha riempito un login",
        CollectionCreated => "ha creato una raccolta",
        CollectionUpdated => "ha modificato una raccolta",
        CollectionDeleted => "ha eliminato una raccolta",
        OrgUserInvited => "ha invitato un membro",
        OrgUserConfirmed => "ha confermato un membro",
        OrgUserUpdated => "ha cambiato i permessi di un membro",
        OrgUserRemoved => "ha tolto un membro",
        OrganizationUpdated => "ha cambiato le regole delle raccolte",
        PolicyUpdated => "ha cambiato il recupero dell'account",
        ResetPasswordEnroll => "si è iscritto al recupero dell'account",
        ResetPasswordWithdraw => "ha lasciato il recupero dell'account",
        AdminResetPassword => "ha recuperato l'account di un membro",
        UserDeleted => "utente eliminato",
        ServerSettingChanged => "impostazione del server cambiata",
        ItemFetched => "ha aperto un elemento riservato",
        RateLimited => "bloccato: troppe richieste",
        BulkAccessAlert => "ha aperto molti elementi in poco tempo",
        AccountLocked => "account bloccato: troppi tentativi",
        InvitationCreated => "invito creato",
        UserDisabled => "utente disattivato dalla console",
        UserEnabled => "utente riattivato dalla console",
        ConsoleLoggedIn => "accesso alla console",
        ConsoleFailedLogIn => "accesso alla console negato: token sbagliato",
        InvitationCodesWrong => "molti codici sbagliati per l'invito di",
        InvitationDeleted => "invito eliminato dalla console",
        OrgUserJoined => "ingresso nell'azienda, da confermare in Passwordkept",
        _ => $"evento {type}",
    };
}
