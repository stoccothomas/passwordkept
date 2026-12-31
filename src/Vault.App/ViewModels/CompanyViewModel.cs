// Passwordkept - password manager
// Original project by Thomas Stocco
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Vault.App.Services;
using Vault.Core.Server;

namespace Vault.App.ViewModels;

/// <summary>A collection with what one member may do in it.</summary>
public sealed partial class CollectionPick(Guid id, string name, bool reserved) : ObservableObject
{
    public Guid Id { get; } = id;
    public string Name { get; } = name;
    public bool Reserved { get; } = reserved;
    [ObservableProperty] public partial bool Selected { get; set; }
    [ObservableProperty] public partial bool ReadOnly { get; set; }
    [ObservableProperty] public partial bool HidePasswords { get; set; }
    /// <summary>Set elsewhere (a Bitwarden app): kept as it is.</summary>
    public bool Manage { get; init; }
}

public sealed partial class MemberRow : ObservableObject
{
    private readonly CompanyViewModel _owner;
    public OrgMember Member { get; }

    public MemberRow(CompanyViewModel owner, OrgMember m, IReadOnlyList<OrgCollection> collections)
    {
        _owner = owner;
        Member = m;
        var loc = Loc.Instance;
        IsAdmin = m.Type is 0 or 1;
        StatusText = m.Status switch
        {
            0 => loc["Company_StatusInvited"],
            1 => loc["Company_StatusAccepted"],
            _ => m.HasPqKey ? loc["Company_StatusConfirmedPq"] : loc["Company_StatusConfirmed"],
        };
        RoleText = m.Type switch { 0 => loc["Company_RoleOwner"], 1 => loc["Company_RoleAdmin"], _ => loc["Company_RoleUser"] };
        Picks = collections.Select(c =>
        {
            var a = m.Collections.FirstOrDefault(x => x.CollectionId == c.Id);
            return new CollectionPick(c.Id, c.Name, c.Reserved) { Selected = a is not null, ReadOnly = a?.ReadOnly ?? false, HidePasswords = a?.HidePasswords ?? false, Manage = a?.Manage ?? false };
        }).ToList();
    }

    public string Email => Member.Email;
    public bool HasName => !string.IsNullOrWhiteSpace(Member.Name);
    /// <summary>The name the member gave, or the e-mail when there is none.</summary>
    public string Title => HasName ? Member.Name! : Member.Email;
    /// <summary>Read to the member before confirming: theirs must show the same in their Company page.</summary>
    public string? FingerprintText => Member.Fingerprint is { } f ? Loc.Instance.Format("Company_Fingerprint", f) : null;
    public bool HasFingerprint => Member.Fingerprint is not null;
    public string StatusText { get; }
    public string RoleText { get; }
    public bool CanConfirm => Member.Status == 1;
    /// <summary>Waits for this administrator: to confirm, or keys to hand over. Shown with an amber "Da fare" tag and in the list at the top.</summary>
    public bool IsTodo => CanConfirm || AwaitsCheck;
    public bool IsOwner => Member.Type == 0;
    public bool CanChange => !IsOwner;
    public IReadOnlyList<CollectionPick> Picks { get; }
    [ObservableProperty] public partial bool IsAdmin { get; set; }
    [ObservableProperty] public partial bool Expanded { get; set; }

    [RelayCommand] private void ToggleExpanded() => Expanded = !Expanded;
    /// <summary>The exit list: for every member who had the keys, except this user.</summary>
    public bool CanExitList => Member.Status == 2 && Member.UserId != _owner.MyUserId;
    public string ExitListName => Loc.Instance.Format("Exit_OpenFor", Title);
    [RelayCommand] private Task ExitListAsync() => _owner.OpenExitListAsync(Member.Id, Title);
    /// <summary>Confirming hands over the keys of the company: only after the fingerprint was read together with the person.</summary>
    [RelayCommand]
    private async Task<bool> ConfirmAsync()
    {
        var roleShown = RoleShown;
        if (!await _owner.Main.AskAsync(Loc.Instance.Format("Company_ConfirmAsk", Who) + RecoveryKeyNote, Loc.Instance["Company_ConfirmSame"], FingerprintAsk("Company_ConfirmTitle"))) return false;
        return await _owner.RunAsync(a => a.ConfirmAsync(_owner.Org!, Member, roleShown), "Company_Confirmed");
    }

    /// <summary>The fingerprint shown large in the question, with "is it the same as the one {name} reads?" and the two answers.</summary>
    private AskOptions FingerprintAsk(string title) => new(Loc.Instance.Format(title, Title), Fingerprint: Member.Fingerprint ?? "",
        FingerprintLabel: Loc.Instance.Format("Fp_Of", Title), Question: Loc.Instance.Format("Company_SameQuestion", Title),
        NoButton: Loc.Instance["Company_NotSame"], Note: Loc.Instance["Company_NotSameNote"]);

    /// <summary>The person as the questions name them: with the e-mail, which is remembered with the keys checked.</summary>
    private string Who => HasName ? $"{Member.Name} ({Member.Email})" : Member.Email;

    /// <summary>The question names the role (see <see cref="RecoveryKeyNote"/>): only then is it remembered with the keys.</summary>
    private bool RoleShown => Member.Type is 0 or 1;

    /// <summary>
    /// The recovery key goes to owners and administrators only with a hand-over whose question names the person and the
    /// role: the role the server tells is said in the question.
    /// </summary>
    private string RecoveryKeyNote => _owner.Org is { } org && _owner.Admin.GetsRecoveryKey(org, Member)
        ? "\n\n" + Loc.Instance.Format("Company_RecoveryKeyNote", Who, RoleText)
          // The fingerprint of the recovery key handed over: the person who receives it reads it back from their page.
          + "\n\n" + Loc.Instance.Format("Company_RecoveryKeyReadBack", Who, ServerAccount.Fingerprint(Vault.Core.Bitwarden.PqCrypto.PublicKeyOf(org.RecoverySeed!)))
        // An owner or administrator is remembered as such with the keys: the role is said in the question anyway.
        : RoleShown ? "\n\n" + Loc.Instance.Format("Company_RoleNote", Who, RoleText) : "";

    /// <summary>Confirmed, has keys to receive, but their keys were never checked with this administrator (or changed since).</summary>
    public bool AwaitsCheck => _owner.Org is { } org && _owner.Admin.AwaitsCheck(org, Member);

    /// <summary>The keys handed over only after the fingerprint was checked with the person, asked once more here.</summary>
    [RelayCommand]
    private async Task HandOverAsync()
    {
        var roleShown = RoleShown;
        if (!await _owner.Main.AskAsync(Loc.Instance.Format("Company_HandOverAsk", Who) + RecoveryKeyNote, Loc.Instance["Company_HandOverSame"], FingerprintAsk("Company_HandOverTitle"))) return;
        await _owner.RunAsync(a => a.HandOverKeysAsync(_owner.Org!, Member, roleShown), "Company_HandedOver");
    }
    // The role is changed only between user and administrator: an owner or a manager (set by a Bitwarden app) keeps theirs.
    private int Role => IsAdmin ? (Member.Type is 0 or 1 ? Member.Type : 1) : (Member.Type == 3 ? 3 : 2);
    [RelayCommand] private Task<bool> SaveAsync() => _owner.RunAsync(a => a.UpdateMemberAsync(_owner.Org!, Member, Role, CompanyViewModel.Access(Picks)), "Company_Saved");

    [RelayCommand]
    private async Task RemoveAsync()
    {
        if (!await _owner.Main.AskAsync(Loc.Instance.Format("Company_ConfirmRemove", Email), Loc.Instance["Company_Remove"],
                new AskOptions(Loc.Instance.Format("Company_RemoveTitle", Title), Danger: true))) return;
        await _owner.RunAsync(a => a.RemoveMemberAsync(_owner.Org!, Member), "Company_Removed");
    }

    // Account recovery of this member: shown when the rule is on; possible when they are enrolled, are not this user,
    // and (for an owner) when this user is an owner too.
    public bool ShowRecovery => _owner.Org?.RecoveryPolicy is 1 or 2 && Member.Status == 2;
    public string RecoveryText => Loc.Instance[Member.RecoveryEnrolled ? "Recovery_MemberEnrolled" : "Recovery_MemberNotEnrolled"];
    public bool CanRecover => ShowRecovery && Member.RecoveryEnrolled && _owner.Org?.RecoverySeed is not null
                              && Member.UserId != _owner.MyUserId && (!IsOwner || _owner.IsOwner);
    [ObservableProperty] public partial bool RecoverExpanded { get; set; }
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TempFeedback))]
    [NotifyCanExecuteChangedFor(nameof(RecoverCommand))]
    public partial string TempPassword { get; set; } = "";
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TempFeedback))]
    [NotifyCanExecuteChangedFor(nameof(RecoverCommand))]
    public partial string RepeatTempPassword { get; set; } = "";
    /// <summary>The temporary master password follows the same rules as any other.</summary>
    public string TempFeedback => CreateViewModel.FeedbackFor(TempPassword, RepeatTempPassword, _owner.Main.Shell);

    [RelayCommand] private void ToggleRecover() { RecoverExpanded = !RecoverExpanded; TempPassword = RepeatTempPassword = ""; }
    internal bool HasUnsavedInput => TempPassword.Length > 0 || RepeatTempPassword.Length > 0;

    private bool CanRecoverNow() => CanRecover && TempPassword.Length > 0 && TempPassword == RepeatTempPassword && TempFeedback.Length == 0;

    [RelayCommand(CanExecute = nameof(CanRecoverNow))]
    private async Task RecoverAsync()
    {
        // The e-mail the keys were checked for on this computer: the recovery is done for that person only.
        var pinned = _owner.Org is { } org ? _owner.Admin.PinnedEmail(org, Member) : null;
        var note = pinned is not null ? "\n\n" + Loc.Instance.Format("Recovery_PinnedIdentity", pinned) : "";
        if (!await _owner.Main.AskAsync(Loc.Instance.Format("Recovery_ConfirmRecover", Who) + note, Loc.Instance["Recovery_Recover"],
                new AskOptions(Danger: true))) return;
        var temp = TempPassword;
        TempPassword = RepeatTempPassword = "";
        await _owner.RunAsync(a => a.RecoverAsync(_owner.Org!, Member, temp), "Recovery_Recovered");
    }
}

/// <summary>One member in the people of a collection.</summary>
public sealed partial class PersonPick(OrgPerson person) : ObservableObject
{
    public OrgPerson Person { get; } = person;
    public string Email => Person.Email;
    /// <summary>"Thomas Stocco · thomas@…", or the e-mail alone.</summary>
    public string Label => string.IsNullOrWhiteSpace(Person.Name) ? Person.Email : $"{Person.Name} · {Person.Email}";
    [ObservableProperty] public partial bool Selected { get; set; }
    [ObservableProperty] public partial bool ReadOnly { get; set; }
    [ObservableProperty] public partial bool HidePasswords { get; set; }
    /// <summary>May change the people of the collection too.</summary>
    [ObservableProperty] public partial bool Manage { get; set; }
}

public sealed partial class CollectionRow : ObservableObject
{
    private readonly CompanyViewModel _owner;

    public CollectionRow(CompanyViewModel owner, OrgCollection c)
    {
        _owner = owner;
        Collection = c;
        Reserved = c.Reserved;
        // The count on the button follows the boxes ticked.
        People.CollectionChanged += (_, e) =>
        {
            foreach (var p in e.NewItems?.OfType<PersonPick>() ?? [])
                p.PropertyChanged += (_, a) => { if (a.PropertyName == nameof(PersonPick.Selected)) PeopleChanged(); };
            PeopleChanged();
        };
    }

    private void PeopleChanged()
    {
        OnPropertyChanged(nameof(PeopleText));
        OnPropertyChanged(nameof(PeopleName));
    }

    public OrgCollection Collection { get; }
    public string Name => Collection.Name;
    /// <summary>This user may change who is in it, and whether it is reserved.</summary>
    public bool CanManage => Collection.Manage;
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TypeText), nameof(TypeName), nameof(ChangeTypeName))]
    public partial bool Reserved { get; set; }
    /// <summary>The kind of the collection, by the list of collections: "Riservata" (lock), "Normale" (folder), or "Da confermare" (lock).</summary>
    public string TypeText => Loc.Instance[Collection.ToConfirm && Reserved ? "Company_TypeToConfirm" : Reserved ? "Company_TypeReserved" : "Company_TypeNormal"];
    /// <summary>Not in the list of collections (or listed under another name): for an administrator to confirm (see OrgInfo.KindUnconfirmed).</summary>
    public bool ToConfirm => Collection.ToConfirm;
    /// <summary>
    /// To confirm: the kind it seems to have now (the server says reserved, or it holds an item sealed with the reserved key),
    /// said next to its name and taken by "confirm all as shown". The administrator decides.
    /// </summary>
    public bool SuggestedReserved => Collection.SuggestedReserved;
    public string SuggestedText => Loc.Instance[SuggestedReserved ? "Company_SuggestedReserved" : "Company_SuggestedNormal"];
    public string ConfirmOrdinaryName => Loc.Instance.Format("Company_ConfirmOrdinaryOf", Name);
    public string ConfirmReservedName => Loc.Instance.Format("Company_ConfirmReservedOf", Name);
    /// <summary>This one confirmed as normal, asked first with its name.</summary>
    [RelayCommand] private Task ConfirmOrdinaryAsync() => _owner.ConfirmKindsAsync([(this, false)]);
    /// <summary>This one confirmed as reserved, asked first with its name.</summary>
    [RelayCommand] private Task ConfirmReservedAsync() => _owner.ConfirmKindsAsync([(this, true)]);
    public string TypeName => Loc.Instance.Format("Company_TypeOf", Name, TypeText);
    public string ChangeTypeName => Loc.Instance.Format("Company_ChangeTypeOf", Name);
    /// <summary>"3 persone · permessi": how many are in it, and what the button opens.</summary>
    public string PeopleText => Loc.Instance.Format(PeopleCount == 1 ? "Company_PeopleOne" : "Company_PeopleMany", PeopleCount);
    /// <summary>The people ticked once they are on screen (saved or not), else how many the server counts.</summary>
    private int PeopleCount => People.Count > 0 ? People.Count(p => p.Selected) : Collection.PeopleCount;
    public string PeopleName => Loc.Instance.Format("Company_PeopleOf", PeopleText, Name);

    /// <summary>Normal to reserved or back: asked first, saying what changes.</summary>
    [RelayCommand] private Task ChangeTypeAsync() => _owner.SetReservedAsync(this, !Reserved);
    [ObservableProperty] public partial bool Expanded { get; set; }
    /// <summary>Raised each time the row is asked from the sidebar: the page scrolls to it.</summary>
    [ObservableProperty] public partial int Focused { get; set; }
    public ObservableCollection<PersonPick> People { get; } = [];

    [RelayCommand]
    private async Task ToggleExpandedAsync()
    {
        Expanded = !Expanded;
        if (Expanded) await _owner.LoadPeopleAsync(this);
    }

    [RelayCommand]
    private async Task SavePeopleAsync()
    {
        var chosen = People.Where(p => p.Selected).Select(p => (p.Person.Id, new CollectionAccess(Collection.Id, p.ReadOnly, p.HidePasswords, p.Manage))).ToList();
        if (await _owner.RunAsync(a => a.SetCollectionPeopleAsync(_owner.Org!, Collection.Id, chosen), "Company_Saved")) Expanded = false;
    }

    /// <summary>Shown as it is now on the server.</summary>
    internal void Reset(bool value) => Reserved = value;
}

/// <summary>A member who left: their exit list stays available.</summary>
public sealed partial class FormerRow(CompanyViewModel owner, FormerMember member)
{
    public FormerMember Member { get; } = member;
    public string Title => string.IsNullOrWhiteSpace(Member.Name) ? Member.Email : Member.Name!;
    public string Detail => Member.Ended is { } d ? Loc.Instance.Format("Exit_LeftOn", Member.Email, d.ToLocalTime().ToString("d", Loc.Instance.Culture)) : Member.Email;
    /// <summary>Passwords still to change from this person's exit list; null when it could not be read.</summary>
    public int? ToChange { get; set; }
    public bool Completed => ToChange == 0;
    // "Da cambiare: 3": the same words as the list, and no plural forms to get wrong in 25 languages.
    public string? ToChangeText => ToChange is > 0 and var n ? $"{Loc.Instance["Exit_StatusToChange"]}: {n}" : null;
    public bool HasToChangeText => ToChangeText is not null;
    public string ExitListName => Loc.Instance.Format("Exit_OpenFor", Title);
    [RelayCommand] private Task ExitListAsync() => owner.OpenExitListAsync(Member.Id, Title);
}

/// <summary>
/// The organization on the server, for its administrators: members (invite, confirm, rights, remove) and
/// collections (new, reserved). Confirming hands the keys over, so it can only be done here, never from the
/// web console: with ML-KEM for Passwordkept, and with RSA too when the Bitwarden apps are allowed.
/// </summary>
public sealed partial class CompanyViewModel : ObservableObject
{
    internal MainViewModel Main { get; }
    private readonly ServerVault _server;
    private readonly ServerAdmin _admin;

    public CompanyViewModel(MainViewModel main, ServerVault server, Guid? focusCollection = null)
    {
        Main = main;
        _focus = focusCollection;
        _server = server;
        // The member keys checked with the person are remembered on this computer: only those get keys by themselves.
        _admin = new ServerAdmin(server.Account, new MemberKeyPins(main.Shell.Settings.MemberKeyPins, main.Shell.Settings.Save));
        _ = OpenAsync();
    }

    private bool _opening = true;
    private string? _state;
    private bool _hadOrg;

    /// <summary>What the page depends on: the organization, this user's place in it and its rules.</summary>
    private string State() => string.Join("|", _server.Account.OrganizationExists, string.Join(",",
        _server.Account.Orgs.Values.OrderBy(o => o.Id).Select(o =>
            $"{o.Id}:{o.Status}:{o.Type}:{o.Key is not null}:{o.LimitCollectionCreation}:{o.AdminSeesAll}:{o.RecoveryPolicy}:{o.RecoverySeed is not null}:{o.RecoveryCompared}")));

    internal Guid MyUserId => _server.Account.UserId;
    internal ServerAdmin Admin => _admin;

    /// <summary>
    /// The fingerprint of the organization's recovery key: members check it with an administrator before joining. Made from
    /// the private key this administrator holds (the public key the server gives is pinned and must be the same).
    /// </summary>
    /// <remarks>
    /// A recovery key received from another administrator and not compared yet with whoever turned recovery on is said so:
    /// a server and an insider could have handed this computer a key pair of their own, and its fingerprint would then be
    /// the one members compare with.
    /// </remarks>
    public string? RecoveryFingerprintText => Org is { IsAdmin: true, RecoveryPolicy: 1 or 2, RecoverySeed: { } seed } org
        ? Loc.Instance.Format(org.RecoveryCompared ? "Recovery_AdminFingerprint" : "Recovery_AdminFingerprintUnchecked",
            ServerAccount.Fingerprint(Vault.Core.Bitwarden.PqCrypto.PublicKeyOf(seed))) : null;

    /// <summary>The recovery key held here was received and not compared yet: the button that says it was.</summary>
    public bool RecoveryNotCompared => Org is { IsAdmin: true, RecoveryPolicy: 1 or 2, RecoverySeed: not null, RecoveryPublicKey: not null, RecoveryCompared: false };

    /// <summary>"L'ho confrontata: è uguale": remembered on this computer with the recovery key it was compared for.</summary>
    [RelayCommand]
    private void RecoveryCompared()
    {
        if (Org is not { RecoveryPublicKey: { } pub } org) return;
        var settings = Main.Shell.Settings;
        if (!new OrgKeyPins(settings.OrgKeyPins, settings.Save).ConfirmRecoveryCompared(_server.Account.Api.BaseAddress.ToString(), _server.Account.Email, org.Id, pub))
            return;
        org.RecoveryCompared = true;
        Refresh();
    }
    /// <summary>Members whose keys wait to be checked: said above the list.</summary>
    public bool HasAwaitingCheck => Members.Any(m => m.AwaitsCheck);

    // Account recovery (owners and administrators): off, each member chooses, everybody.
    public IReadOnlyList<string> RecoveryChoices { get; } =
        [Loc.Instance["Recovery_PolicyOff"], Loc.Instance["Recovery_PolicyOptional"], Loc.Instance["Recovery_PolicyRequired"]];
    private bool _recoveryLoading = true;
    [ObservableProperty] public partial int RecoveryPolicy { get; set; }
    partial void OnRecoveryPolicyChanged(int value) { if (!_recoveryLoading) _ = SaveRecoveryAsync(value); }
    /// <summary>The rule is on but this administrator has not received the recovery key yet.</summary>
    public bool RecoveryKeyMissing => Org is { RecoveryPolicy: 1 or 2, RecoverySeed: null, IsAdmin: true };

    private async Task SaveRecoveryAsync(int value)
    {
        if (value != 0 && Org?.RecoveryPolicy == 0
            && !await Main.AskAsync(Loc.Instance["Recovery_ConfirmOn"], Loc.Instance["Recovery_TurnOn"]))
        {
            ShowRecoveryPolicy();
            return;
        }
        if (!await RunAsync(a => a.SetRecoveryPolicyAsync(Org!, value), "Recovery_PolicySaved")) ShowRecoveryPolicy();
    }

    private void ShowRecoveryPolicy()
    {
        _recoveryLoading = true;
        RecoveryPolicy = Org?.RecoveryPolicy ?? 0;
        _recoveryLoading = false;
    }

    /// <summary>Opening the page: first what changed on the server since the last look (rules, an invitation).</summary>
    private async Task OpenAsync()
    {
        await Main.CatchUpWithServerAsync();
        _opening = false;
        _state = State();
        _hadOrg = HasOrg;
        await LoadAsync();
    }

    /// <summary>
    /// The server was read again (every 30 s, or after a change here). Only when the organization or this user's place
    /// in it changed is the page built again: rows being edited are not thrown away for a change elsewhere.
    /// </summary>
    internal void ServerReloaded()
    {
        if (_opening || Busy) return;
        var state = State();
        if (state == _state) return;
        _state = state;
        var changedOrg = HasOrg != _hadOrg;
        _hadOrg = HasOrg;
        if (changedOrg) _ = LoadAsync();
        else { ShowRules(); ShowRecoveryPolicy(); Refresh(); }
    }

    public OrgInfo? Org => _server.Account.Orgs.Values.FirstOrDefault(o => o.IsConfirmed && o.Key is not null);
    public bool HasOrg => Org is not null;
    public bool IsAdmin => Org?.IsAdmin == true;
    public bool ShowAdmin => HasOrg && IsAdmin;
    public bool IsOwner => Org?.IsOwner == true;
    /// <summary>The collections this user reaches: everybody in the organization sees this part.</summary>
    public bool ShowCollections => HasOrg;

    /// <summary>
    /// Without the server the page can be looked at, nothing changed: every change is a request to the server. What it read
    /// before stays shown; members and collections never read (the page opened without the server) are not shown at all.
    /// </summary>
    public bool Offline => Main.ServerOffline;
    public bool CanEdit => !Busy && !Offline;
    private bool _listsRead;
    public bool ShowMemberList => ShowAdmin && (_listsRead || !Offline);
    public bool ShowCollectionList => ShowCollections && (_listsRead || !Offline);

    /// <summary>The server went away or came back: back, members and collections are read again.</summary>
    internal void OfflineChanged()
    {
        if (_opening) return;
        if (!Offline && !Busy) _ = LoadAsync();
        else Refresh();
    }
    public bool CanCreateCollection => Org?.CanCreateCollections == true;

    // The two rules of the organization (owners only).
    private bool _rulesLoading = true;
    [ObservableProperty] public partial bool OnlyAdminsCreate { get; set; }
    [ObservableProperty] public partial bool AdminsSeeAll { get; set; }
    partial void OnOnlyAdminsCreateChanged(bool value) { if (!_rulesLoading) _ = SaveRulesAsync(); }
    partial void OnAdminsSeeAllChanged(bool value) { if (!_rulesLoading) _ = SaveRulesAsync(); }

    private async Task SaveRulesAsync()
    {
        var onlyAdmins = OnlyAdminsCreate;
        var seeAll = AdminsSeeAll;
        if (!await RunAsync(a => a.SetCollectionRulesAsync(Org!, onlyAdmins, seeAll), "Company_RulesSaved")) ShowRules();
    }

    private void ShowRules()
    {
        _rulesLoading = true;
        OnlyAdminsCreate = Org?.LimitCollectionCreation ?? true;
        AdminsSeeAll = Org?.AdminSeesAll ?? true;
        _rulesLoading = false;
    }

    /// <summary>The members, and who of them is in the collection.</summary>
    internal async Task LoadPeopleAsync(CollectionRow row)
    {
        try
        {
            var people = await _admin.PeopleAsync(Org!);
            var inside = (await _admin.CollectionPeopleAsync(Org!, row.Collection.Id)).ToDictionary(p => p.Member, p => p.Access);
            row.People.Clear();
            foreach (var p in people.Where(p => p.Status != 0))
            {
                inside.TryGetValue(p.Id, out var a);
                row.People.Add(new PersonPick(p) { Selected = a is not null, ReadOnly = a?.ReadOnly ?? false, HidePasswords = a?.HidePasswords ?? false, Manage = a?.Manage ?? false });
            }
        }
        catch (Exception e) when (e is ServerRefusedException or HttpRequestException or TaskCanceledException)
        {
            Message = Loc.Instance.Format("Company_Failed", e.Message);
        }
        catch (ObjectDisposedException) { }
    }
    public bool ShowMemberOnly => HasOrg && !IsAdmin;
    /// <summary>Invited or accepted, not yet confirmed by an administrator.</summary>
    public bool IsWaiting => !HasOrg && _server.Account.Orgs.Count > 0;
    /// <summary>One organization per server: only on a server without one.</summary>
    public bool CanCreate => !HasOrg && _server.Account.Orgs.Count == 0 && !_server.Account.OrganizationExists && !ManyOrganizations;
    /// <summary>The server has its organization, and this user is not invited to it (yet).</summary>
    public bool IsOutside => !HasOrg && _server.Account.Orgs.Count == 0 && _server.Account.OrganizationExists && !ManyOrganizations;
    /// <summary>The server lists more than one organization for this account, none of them the one of this computer: none is used.</summary>
    public bool ManyOrganizations => _server.Account.OrganizationNotChosen;
    public string OrgName => Org?.Name ?? "";
    public string KeysText => Loc.Instance[_server.Account.BitwardenApps ? "Company_KeysMixed" : "Company_KeysPq"];
    public string MemberText => Loc.Instance.Format(CanCreateCollection ? "Company_MemberTextCreate" : "Company_MemberText", OrgName);
    /// <summary>
    /// The fingerprint of the organization key, the same for every member: a member whose Passwordkept refuses new keys
    /// compares the one it shows with this one before accepting them.
    /// </summary>
    /// <remarks>
    /// The fingerprint of the reserved key follows, for who holds it: a member asked to take a reserved key for the first
    /// time compares it with this one. A member shown it here is asked to compare it too: the very first reading takes the
    /// reserved key the server gives with no question (nothing remembered yet to check it against).
    /// </remarks>
    public string? OrgFingerprintText => Org?.KeyFingerprint is { } f
        ? Loc.Instance.Format("Company_OrgFingerprint", f)
          + (Org.ReservedKeyFingerprint is { } r ? "\n" + Loc.Instance.Format(Org.IsAdmin ? "Company_ReservedFingerprint" : "Company_ReservedFingerprintMember", r) : "")
        : null;

    /// <summary>
    /// This user's fingerprint, read to the administrator who confirms, and again before keys given later. It comes from
    /// the keys derived on this computer, never the ones the server tells: both sides show the same only when the server
    /// swapped nothing.
    /// </summary>
    public string? MyFingerprint => _server.Account.MyFingerprint is not { } f ? null
        : Org is null ? Loc.Instance.Format("Company_YourFingerprint", f) : Loc.Instance.Format("Company_YourFingerprintLater", f);

    // ---- the fingerprints, each on its own card (a screen reader reads them one by one)
    public string? MyFingerprintValue => _server.Account.MyFingerprint;
    public string MyFingerprintHelp => Loc.Instance[Org is null ? "Fp_YoursHelp" : "Fp_YoursHelpLater"];
    public string? OrgFingerprintValue => Org?.KeyFingerprint;
    public string? ReservedFingerprintValue => Org?.KeyFingerprint is null ? null : Org.ReservedKeyFingerprint;
    public string? ReservedFingerprintHelp => Org is { IsAdmin: false } ? Loc.Instance["Fp_ReservedHelpMember"] : null;
    public string? RecoveryFingerprintValue => Org is { IsAdmin: true, RecoveryPolicy: 1 or 2, RecoverySeed: { } seed }
        ? ServerAccount.Fingerprint(Vault.Core.Bitwarden.PqCrypto.PublicKeyOf(seed)) : null;
    public string RecoveryFingerprintHelp => Loc.Instance[Org?.RecoveryCompared == true ? "Fp_RecoveryHelp" : "Fp_RecoveryHelpUnchecked"];
    public bool HasFingerprints => MyFingerprintValue is not null || OrgFingerprintValue is not null;

    // ---- "Da fare": what waits for this person, at the top of the page
    public IReadOnlyList<MemberRow> TodoMembers => Members.Where(m => m.IsTodo).ToList();
    public bool HasTodoMembers => Members.Any(m => m.IsTodo);
    public bool HasTodo => HasTodoMembers || ManifestForked || ReservedItemsUnexpected || ManifestUnreadable || HasToComplete || HasToConfirm || RecoveryNotCompared;

    /// <summary>When the page was read from the server, said in its heading with the button that reads it again.</summary>
    [ObservableProperty] public partial DateTime? LoadedAt { get; private set; }
    public string UpdatedText => LoadedAt is { } t ? Loc.Instance.Format("Company_UpdatedAt", t.ToString("t", Loc.Instance.Culture)) : "";
    partial void OnLoadedAtChanged(DateTime? value) => OnPropertyChanged(nameof(UpdatedText));
    [RelayCommand]
    private async Task ReloadAsync()
    {
        if (Busy) return;
        await Main.CatchUpWithServerAsync();
        await LoadAsync();
    }
    /// <summary>The note of the last action, closed by hand.</summary>
    [RelayCommand] private void DismissMessage() => Message = null;

    public ObservableCollection<MemberRow> Members { get; } = [];
    /// <summary>Who left and still has passwords to change (or whose list could not be read).</summary>
    public ObservableCollection<FormerRow> FormerMembers { get; } = [];
    public bool HasFormerMembers => FormerMembers.Count > 0;
    /// <summary>Who left with every password changed: kept, out of the way.</summary>
    public ObservableCollection<FormerRow> FormerDone { get; } = [];
    public bool HasFormerDone => FormerDone.Count > 0;
    public string FormerDoneHeader => Loc.Instance.Format("Exit_FormerDone", FormerDone.Count);
    [ObservableProperty] public partial bool ShowFormerDone { get; set; }
    [RelayCommand] private void ToggleFormerDone() => ShowFormerDone = !ShowFormerDone;

    /// <summary>The exit list being shown, in place of the rest of the page.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowPage))]
    public partial ExitListViewModel? ExitPanel { get; private set; }
    public bool ShowPage => ExitPanel is null;

    internal async Task OpenExitListAsync(Guid memberId, string title)
    {
        if (Org is not { } org) return;
        ExitPanel = new ExitListViewModel(this, _server, _admin, org, memberId, title);
        await ExitPanel.LoadAsync();
    }

    internal void CloseExitList() => ExitPanel = null;

    /// <summary>Back on the page after changing an item: the list is read again.</summary>
    internal Task ResumeAsync() => ExitPanel?.LoadAsync() ?? Task.CompletedTask;

    /// <summary>Something typed here and not sent yet: leaving the page would lose it.</summary>
    public bool HasUnsavedInput =>
        NewOrgName.Trim().Length > 0 || FirstCollection.Trim().Length > 0 || InviteEmails.Trim().Length > 0 || NewCollectionName.Trim().Length > 0
        || Members.Any(m => m.HasUnsavedInput);
    public ObservableCollection<CollectionRow> Collections { get; } = [];

    private Guid? _focus;

    /// <summary>Opened from the right-click on a collection: its people open, the row brought into view (the others closed).</summary>
    internal void FocusCollection(Guid id)
    {
        _focus = id;
        if (Collections.FirstOrDefault(r => r.Collection.Id == id) is not { } row) return; // not loaded yet: done after loading
        _focus = null;
        foreach (var r in Collections) if (r != row) r.Expanded = false;
        if (!row.Expanded && row.CanManage) row.ToggleExpandedCommand.Execute(null);
        row.Focused++;
    }
    public ObservableCollection<CollectionPick> InvitePicks { get; } = [];
    /// <summary>
    /// The collections the list of collections does not name (see OrgInfo.KindUnconfirmed), shown by name to an administrator
    /// holding the reserved key, each with the kind it seems to have now: only an administrator's decision puts them in the
    /// list, never Passwordkept by itself. After the update, before any list, every collection is here.
    /// </summary>
    public ObservableCollection<CollectionRow> ToConfirm { get; } = [];
    public bool HasToConfirm => ToConfirm.Count > 0;
    /// <summary>
    /// The server showed this computer a list of collections that does not follow from the one kept here (see
    /// OrgInfo.ManifestForked): said to administrators holding the reserved key, the collections concerned waiting with the
    /// ones to confirm.
    /// </summary>
    public bool ManifestForked => Org is { CanDecideKinds: true, ManifestForked: true };

    /// <summary>
    /// Collections whose kind was decided in the list but not completed (the server's flag, or items sealed with the other
    /// key): a change stopped half way, completed with one button (see ServerVault.KindsToComplete).
    /// </summary>
    public string ToCompleteNames => Org is { } o ? string.Join(", ", ToCompleteKinds(o).Keys
        .Select(c => Collections.FirstOrDefault(r => r.Collection.Id == c)?.Name ?? o.CollectionNames.GetValueOrDefault(c) ?? "?")
        .Order(StringComparer.CurrentCultureIgnoreCase)) : "";
    public bool HasToComplete => Org is { } o && ToCompleteKinds(o).Count > 0;
    /// <summary>Looked at once for each refresh of the page (see <see cref="Refresh"/>), not for each value shown.</summary>
    private IReadOnlyDictionary<Guid, bool> ToCompleteKinds(OrgInfo o)
    {
        if (_toComplete is { } c && c.Org == o.Id) return c.Kinds;
        var kinds = _server.KindsToComplete(o.Id);
        _toComplete = (o.Id, kinds);
        return kinds;
    }
    private (Guid Org, IReadOnlyDictionary<Guid, bool> Kinds)? _toComplete;

    /// <summary>
    /// The server gives a list of collections that does not open with the reserved key (see OrgInfo.ManifestUnreadable):
    /// an administrator holding that key may write a new one over it, after a question.
    /// </summary>
    public bool ManifestUnreadable => Org is { CanDecideKinds: true, ManifestUnreadable: true };

    [RelayCommand]
    private async Task ReplaceUnreadableManifestAsync()
    {
        if (Org is not { CanDecideKinds: true, ManifestUnreadable: true } org) return;
        if (!await Main.AskAsync(Loc.Instance["Company_ManifestReplaceAsk"], Loc.Instance["Company_ManifestReplace"], new AskOptions(Danger: true))) return;
        await RunAsync(_ => Main.RunOnServerAsync(s => s.ReplaceUnreadableManifestAsync(org.Id)), "Company_ManifestReplaced");
    }

    /// <summary>Completes the kinds stopped half way: asked first, with the items that would leave the reserved key.</summary>
    [RelayCommand]
    private async Task CompleteKindsAsync()
    {
        if (Org is not { } org) return;
        var kinds = _server.KindsToComplete(org.Id);
        if (kinds.Count == 0) return;
        var text = Loc.Instance.Format("Company_CompleteAsk", string.Join("\n", kinds.Select(k =>
            "• " + Loc.Instance.Format("Company_TypeOf", Collections.FirstOrDefault(r => r.Collection.Id == k.Key)?.Name ?? org.CollectionNames.GetValueOrDefault(k.Key) ?? "?",
                Loc.Instance[k.Value ? "Company_TypeReserved" : "Company_TypeNormal"]))));
        // Only the items the decisions made on this computer recorded (see ServerVault.ItemsToComplete), read whole first.
        var leaving = _server.ItemsToComplete(org.Id);
        if (await PrepareLeavingAsync(leaving) is not { } details) return;
        if (leaving.Count > 0) text += "\n\n" + Loc.Instance.Format("Company_ConfirmOrdinaryItems", string.Join("\n", details.Select(LeavingQuestion.Line)));
        if (LeavingQuestion.Same(details, move: false) is { } same) text += "\n\n" + same;
        // It seals again or unseals: Enter never says yes by itself (the focus on "Annulla").
        if (!await Main.AskAsync(text, Loc.Instance["Company_Complete"], new AskOptions(Danger: true)))
        {
            _server.ForgetShownLeaving(leaving.Select(i => i.Id));
            return;
        }
        var unseal = leaving.Select(i => i.Id).ToList();
        if (await RunAsync(_ => Main.RunOnServerAsync(s => s.CompleteKindsAsync(org.Id, unseal)), "Company_Completed"))
        {
            var notes = new List<string>();
            // Items listed there after the question: not touched, left for a decision of their own (to confirm).
            if (_server.CompleteLeftForLater is { Count: > 0 } later) notes.Add(Loc.Instance.Format("Company_CompletedNewLater", string.Join(", ", later)));
            // Reserved items that were there already and that no decision made here covers: they need a confirmation of their own.
            if (_server.CompleteNeedsOwnConfirmation is { Count: > 0 } own) notes.Add(Loc.Instance.Format("Company_CompletedOwnConfirmation", string.Join(", ", own)));
            if (NotUnsealedNote() is { } changed) notes.Add(changed);
            if (ChangedSinceDecisionNote() is { } since) notes.Add(since);
            if (RekeyFailedNote() is { } failed) notes.Add(failed);
            if (notes.Count > 0) Message = Loc.Instance["Company_Completed"] + " " + string.Join(" ", notes);
        }
    }

    /// <summary>
    /// Items the last decision or "Completa" left in the reserved key because the server gave something else than what was
    /// shown (see ServerVault.NotUnsealedChanged): said by title, null when none.
    /// </summary>
    private string? NotUnsealedNote() => _server.NotUnsealedChanged is { Count: > 0 } changed
        ? Loc.Instance.Format("Company_NotUnsealedChanged", string.Join(", ", changed)) : null;

    /// <summary>
    /// Items of a decision that held something else when they were to be sealed again (see ServerVault.ChangedSinceDecision):
    /// out of the decision, said once by title, null when none.
    /// </summary>
    private string? ChangedSinceDecisionNote() => _server.ChangedSinceDecision is { Count: > 0 } changed
        ? Loc.Instance.Format("Company_ChangedSinceDecision", string.Join(", ", changed)) : null;

    /// <summary>Items the last decision or "Completa" could not seal again (see ServerVault.RekeyFailed): said by title, null when none.</summary>
    private string? RekeyFailedNote() => _server.RekeyFailed is { Count: > 0 } failed
        ? Loc.Instance.Format("Company_RekeyFailed", string.Join(", ", failed)) : null;

    /// <summary>
    /// Before the question on items leaving the reserved key: the ones not read whole yet are fetched (the progress in the
    /// message), then each is described (see ServerVault.PrepareLeavingAsync). Null when it stopped, said in the message: too
    /// many opened in little time (tried again, only the rest is fetched), or the server refused.
    /// </summary>
    private async Task<IReadOnlyList<LeavingItem>?> PrepareLeavingAsync(IReadOnlyList<(Guid Id, string Title)> items)
    {
        if (items.Count == 0) return [];
        if (Busy) return null;
        Busy = true;
        Message = null;
        try
        {
            var progress = new Progress<(int Done, int Total)>(p => Message = p.Total == 0 ? null : Loc.Instance.Format("Leaving_Fetching", p.Done, p.Total));
            var details = await _server.PrepareLeavingAsync(items, progress);
            Message = null;
            return details;
        }
        catch (TooManyOpensException) { Message = Loc.Instance["Leaving_TooMany"]; }
        catch (Exception e) when (e is ServerRefusedException or HttpRequestException or TaskCanceledException) { Message = Loc.Instance.Format("Company_Failed", e.Message); }
        catch (ObjectDisposedException) { } // locked meanwhile
        finally { Busy = false; }
        return null;
    }

    /// <summary>
    /// A collection the list names ordinary holds reserved items nobody decided on this computer to unseal (see
    /// OrgInfo.ReservedItemsUnexpected): said to administrators, the collection waiting with the ones to confirm.
    /// </summary>
    public bool ReservedItemsUnexpected => Org is { ReservedItemsUnexpected: true };
    /// <summary>"Conferma tutte come indicato": when more than one waits.</summary>
    public bool CanConfirmAll => ToConfirm.Count > 1;

    [ObservableProperty] public partial string? Message { get; private set; }
    [ObservableProperty] [NotifyPropertyChangedFor(nameof(CanEdit))] public partial bool Busy { get; private set; }
    [ObservableProperty] public partial string NewOrgName { get; set; } = "";
    [ObservableProperty] public partial string FirstCollection { get; set; } = "";
    [ObservableProperty] public partial string InviteEmails { get; set; } = "";
    [ObservableProperty] public partial bool InviteAdmin { get; set; }
    [ObservableProperty] public partial string NewCollectionName { get; set; } = "";
    [ObservableProperty] public partial bool NewCollectionReserved { get; set; }

    internal static IEnumerable<CollectionAccess> Access(IEnumerable<CollectionPick> picks) =>
        picks.Where(p => p.Selected).Select(p => new CollectionAccess(p.Id, p.ReadOnly, p.HidePasswords, p.Manage));

    private async Task LoadAsync()
    {
        ShowRules();
        ShowRecoveryPolicy();
        if (!HasOrg || Offline) { Refresh(); return; }
        Busy = true;
        try
        {
            var cols = await _admin.CollectionsAsync(Org!);
            Collections.Clear();
            foreach (var c in cols) Collections.Add(new CollectionRow(this, c));
            ToConfirm.Clear();
            foreach (var r in Collections.Where(r => r.ToConfirm)) ToConfirm.Add(r);
            if (_focus is { } wanted) FocusCollection(wanted);
            if (IsAdmin)
            {
                // Members confirmed before they had a post-quantum key get it now, when that key was checked with them;
                // the others are shown with their fingerprint, waiting for the check.
                if (await _admin.CompletePqKeysAsync(Org!) > 0) Message = Loc.Instance["Company_PqCompleted"];
                // The recovery key never goes by itself: owners and administrators without it wait for a hand-over that
                // names the person and the role (shown as waiting in the list).
                // Rights are given only on the collections this administrator manages; the others stay as they are.
                var manageable = cols.Where(c => c.Manage).ToList();
                var members = await _admin.MembersAsync(Org!);
                Members.Clear();
                foreach (var m in members) Members.Add(new MemberRow(this, m, manageable));
                FormerMembers.Clear();
                FormerDone.Clear();
                var noNames = new Dictionary<Guid, string>();
                foreach (var f in await _admin.FormerMembersAsync(Org!))
                {
                    var row = new FormerRow(this, f);
                    // What is still to change, from the same list the "Elenco di uscita" page shows.
                    try { row.ToChange = _server.BuildExitList(await _admin.ExitListAsync(Org!, f.Id), noNames).ToChange; }
                    catch (ServerRefusedException) { }
                    (row.Completed ? FormerDone : FormerMembers).Add(row);
                }
                InvitePicks.Clear();
                foreach (var c in manageable) InvitePicks.Add(new CollectionPick(c.Id, c.Name, c.Reserved));
            }
            _listsRead = true;
            LoadedAt = DateTime.Now;
        }
        catch (Exception e) when (e is ServerRefusedException or HttpRequestException or TaskCanceledException)
        {
            Message = Loc.Instance.Format("Company_Failed", e.Message);
        }
        catch (ObjectDisposedException) { } // locked meanwhile
        finally { Busy = false; Refresh(); }
    }

    private void Refresh()
    {
        _toComplete = null;
        OnPropertyChanged(string.Empty);
    }

    /// <summary>Runs one administrator action, then reads members and collections again. True when it went through.</summary>
    internal async Task<bool> RunAsync(Func<ServerAdmin, Task> action, string doneText)
    {
        if (Busy || Offline) return false;
        Busy = true;
        Message = null;
        var ok = false;
        try
        {
            await action(_admin);
            await Main.ReloadFromServerAsync();
            Message = Loc.Instance[doneText];
            ok = true;
        }
        catch (MemberKeysChangedException) { Message = Loc.Instance["Company_MemberKeysChanged"]; }
        catch (KindChangedMeanwhileException) { Message = Loc.Instance["Company_KindChangedMeanwhile"]; }
        catch (KindsNotCompletedException e) { Message = Loc.Instance.Format("Company_NotCompleted", string.Join(", ", e.Names)); }
        catch (ManifestChainUnavailableException) { Message = Loc.Instance["Company_ManifestChainUnavailable"]; }
        // Too many items fetched in little time: what was decided is kept ("Completa" does the rest), nothing taken as changed.
        catch (TooManyOpensException) { Message = Loc.Instance["Leaving_TooMany"]; }
        // The organization gone from the reading meanwhile, or a state the core does not expect: said, never the end of the page.
        catch (KeyNotFoundException e)
        {
            // Said to the person and kept in the error log: a state the core does not expect is worth looking into.
            Services.ErrorLog.Write(e);
            Message = Loc.Instance["Company_ReadAgain"];
        }
        catch (RecoveryCheckException e) { Message = Loc.Instance[e.NeverChecked ? "Recovery_NeverChecked" : "Recovery_KeysDiffer"]; }
        catch (Exception e) when (e is ServerRefusedException or HttpRequestException or TaskCanceledException or InvalidOperationException or ServerSaveException)
        {
            Message = Loc.Instance.Format("Company_Failed", e.Message);
        }
        catch (ObjectDisposedException) { return false; } // locked meanwhile
        // The keys of the server are not the ones remembered: never kept open on them, locked as the periodic check does.
        catch (Vault.Core.Server.ServerVault.KeysChangedException) { Main.LockForKeys(); return false; }
        // Anything else (keys refused while reading again, an answer that cannot be read): said and logged, never lost.
        catch (Exception e)
        {
            Services.ErrorLog.Write(e);
            Message = Loc.Instance.Format("Company_Failed", e.Message);
        }
        finally { Busy = false; }
        var result = Message;
        await LoadAsync();
        Message = result ?? Message;
        return ok;
    }

    [RelayCommand]
    private Task<bool> CreateOrganizationAsync()
    {
        if (NewOrgName.Trim().Length == 0) return Task.FromResult(false);
        var first = FirstCollection.Trim().Length > 0 ? FirstCollection : Loc.Instance["Company_DefaultCollection"];
        return RunAsync(a => a.CreateOrganizationAsync(NewOrgName, first), "Company_Created");
    }

    [RelayCommand]
    private async Task InviteAsync()
    {
        var emails = InviteEmails.Split([',', ';', ' ', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries).Where(e => e.Contains('@')).ToList();
        if (emails.Count == 0) return;
        IReadOnlyList<InviteCode> codes = [];
        InviteCodes = "";
        var ok = await RunAsync(async a => codes = await a.InviteAsync(Org!, emails, InviteAdmin ? 1 : 2, Access(InvitePicks)), "Company_Invited");
        if (ok) InviteEmails = "";
        // Shown only now, also when what came after the invitation failed: the server keeps no copy it could show again.
        if (codes.Count > 0)
            InviteCodes = string.Join(Environment.NewLine, codes.Select(c => $"{c.Email}   {(c.Code.Length > 0 ? c.Code : Loc.Instance["Company_InviteCodeElsewhere"])}"));
    }

    /// <summary>The invitation codes of the last invitation, one line per address: to be copied and handed over.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasInviteCodes))]
    public partial string InviteCodes { get; private set; } = "";
    public bool HasInviteCodes => InviteCodes.Length > 0;

    [RelayCommand]
    private async Task CreateCollectionAsync()
    {
        var name = NewCollectionName.Trim();
        if (name.Length == 0) return;
        if (await RunAsync(a => a.CreateCollectionAsync(Org!, name, NewCollectionReserved), "Company_CollectionCreated"))
        {
            NewCollectionName = "";
            NewCollectionReserved = false;
        }
    }

    internal async Task SetReservedAsync(CollectionRow row, bool reserved)
    {
        var text = Loc.Instance.Format(reserved ? "Company_ConfirmReserve" : "Company_ConfirmUnreserve", row.Name);
        // Made ordinary: the items that leave the reserved key are listed by title first. Which items a collection holds
        // is told by the server alone, so the person checks the list; only those items are sealed again.
        IReadOnlyList<Guid>? unseal = null;
        // Made normal, the list of collections holds the name, known only to whoever is in the collection and holds the
        // reserved key; made reserved, the name does not matter.
        if (!CanDecide(Org!, reserved ? [] : [row]))
        {
            Message = CannotDecideText(_server.Account.Orgs[Org!.Id]);
            return;
        }
        if (!reserved)
        {
            var leaving = _server.ItemsLeavingReserved(Org!.Id, row.Collection.Id);
            // Read whole first (see PrepareLeavingAsync): the ones without a key of their own are shown with every field.
            if (await PrepareLeavingAsync(leaving) is not { } details) return;
            unseal = leaving.Select(i => i.Id).ToList();
            // Every title: the person accepts exactly this list (the dialog scrolls when it is long).
            var titles = string.Join("\n", details.Select(LeavingQuestion.Line));
            text += "\n\n" + (leaving.Count == 0 ? Loc.Instance["Company_UnreserveNoItems"] : Loc.Instance.Format("Company_UnreserveItems", titles));
            if (LeavingQuestion.Same(details, move: false) is { } same) text += "\n\n" + same;
        }
        if (!await Main.AskAsync(text, Loc.Instance[reserved ? "Company_Reserve" : "Company_Unreserve"],
                new AskOptions(Loc.Instance.Format(reserved ? "Company_ReserveTitle" : "Company_UnreserveTitle", row.Name), Danger: true)))
        {
            if (unseal is not null) _server.ForgetShownLeaving(unseal);
            return;
        }
        if (await RunAsync(_ => Main.RunOnServerAsync(s => s.SetCollectionReservedAsync(Org!.Id, row.Collection.Id, reserved, unseal)), reserved ? "Company_Reserved" : "Company_Unreserved"))
        {
            row.Reset(reserved);
            var notes = new[] { NotUnsealedNote(), ChangedSinceDecisionNote(), RekeyFailedNote() }.OfType<string>().ToList();
            if (notes.Count > 0) Message = Loc.Instance["Company_Unreserved"] + " " + string.Join(" ", notes);
        }
    }

    /// <summary>
    /// Collections waiting for a confirmation, each with the kind chosen (true: reserved): asked first with every name and
    /// kind, and the items added meanwhile with the reserved key that leave it in the ones made normal (told by the server
    /// alone, so the person checks the list; only those are sealed again). One change of the list of collections.
    /// </summary>
    internal async Task ConfirmKindsAsync(IReadOnlyList<(CollectionRow Row, bool Reserved)> rows)
    {
        if (rows.Count == 0 || Org is not { } org) return;
        if (!CanDecide(org, rows.Where(r => !r.Reserved).Select(r => r.Row)))
        {
            Message = CannotDecideText(_server.Account.Orgs[org.Id]);
            return;
        }
        var text = Loc.Instance.Format("Company_ConfirmKindsAsk", string.Join("\n", rows.Select(r =>
            "• " + Loc.Instance.Format("Company_TypeOf", r.Row.Name, Loc.Instance[r.Reserved ? "Company_TypeReserved" : "Company_TypeNormal"]))));
        var kinds = rows.ToDictionary(r => r.Row.Collection.Id, r => r.Reserved);
        // The ones made normal together: an item in two of them leaves the reserved key too.
        var leaving = _server.ItemsLeavingReserved(org.Id, kinds.Where(k => !k.Value).Select(k => k.Key).ToList());
        if (await PrepareLeavingAsync(leaving) is not { } details) return;
        if (leaving.Count > 0) text += "\n\n" + Loc.Instance.Format("Company_ConfirmOrdinaryItems", string.Join("\n", details.Select(LeavingQuestion.Line)));
        if (LeavingQuestion.Same(details, move: false) is { } same) text += "\n\n" + same;
        // Items leaving the reserved key: Enter never says yes by itself (the focus on "Annulla").
        if (!await Main.AskAsync(text, Loc.Instance[rows.Count > 1 ? "Company_ConfirmAllSuggested" : rows[0].Reserved ? "Company_ConfirmReserved" : "Company_ConfirmOrdinary"],
                new AskOptions(Danger: leaving.Count > 0)))
        {
            _server.ForgetShownLeaving(leaving.Select(i => i.Id));
            return;
        }
        var unseal = leaving.Select(i => i.Id).ToList();
        var confirmed = 0;
        if (await RunAsync(_ => Main.RunOnServerAsync(async s => confirmed = await s.ConfirmKindsAsync(org.Id, kinds, unseal)), "Company_ConfirmedKinds"))
        {
            if (confirmed < kinds.Count)
                // Some were no longer waiting (decided meanwhile elsewhere): said, with how many went through.
                Message = confirmed == 0 ? Loc.Instance["Company_ConfirmedKindsNone"] : Loc.Instance.Format("Company_ConfirmedKindsPartly", confirmed, kinds.Count);
            if (NotUnsealedNote() is { } changed) Message += " " + changed;
            if (ChangedSinceDecisionNote() is { } since) Message += " " + since;
            if (RekeyFailedNote() is { } failed) Message += " " + failed;
        }
    }

    /// <summary>Whether this user decides the kinds of these collections: an administrator holding the reserved key, in each of them (the list holds their names; none for one made reserved).</summary>
    private bool CanDecide(OrgInfo org, IEnumerable<CollectionRow> rows) =>
        _server.Account.Orgs.TryGetValue(org.Id, out var o) && o.CanDecideKinds && rows.All(r => o.CollectionNames.ContainsKey(r.Collection.Id));

    /// <summary>
    /// Why the kind of a collection cannot be decided here: the role or the reserved key is missing (only owners and
    /// administrators holding it decide), or this person is not in the collection (the list holds the name, seen only by its members).
    /// </summary>
    private static string CannotDecideText(OrgInfo org) =>
        Loc.Instance[org.CanDecideKinds ? "Company_UnreserveNotInCollection" : "Company_KindNeedsAdmin"];

    [RelayCommand] private Task ConfirmAllSuggestedAsync() => ConfirmKindsAsync(ToConfirm.Select(r => (r, r.SuggestedReserved)).ToList());

    /// <summary>"Cosa cambia?": the comparison of the two kinds of collection, opened on request.</summary>
    [ObservableProperty] public partial bool ShowTypesHelp { get; set; }
    [RelayCommand] private void ToggleTypesHelp() => ShowTypesHelp = !ShowTypesHelp;

    /// <summary>The kind of a new collection: normal (the default) or reserved.</summary>
    public bool NewCollectionNormal
    {
        get => !NewCollectionReserved;
        set => NewCollectionReserved = !value;
    }
    partial void OnNewCollectionReservedChanged(bool value) => OnPropertyChanged(nameof(NewCollectionNormal));

    [RelayCommand] private void Close() => Main.CloseCompany();
}
