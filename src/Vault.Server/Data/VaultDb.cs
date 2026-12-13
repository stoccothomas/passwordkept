// Passwordkept - password manager
// Original project by Stocco Thomas, TECH.TEAM Informatica
// SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)

using Microsoft.EntityFrameworkCore;

namespace Vault.Server.Data;

public sealed class VaultDb(DbContextOptions<VaultDb> options) : DbContext(options)
{
    public DbSet<User> Users => Set<User>();
    public DbSet<Invitation> Invitations => Set<Invitation>();
    public DbSet<Device> Devices => Set<Device>();
    public DbSet<Folder> Folders => Set<Folder>();
    public DbSet<Cipher> Ciphers => Set<Cipher>();
    public DbSet<CipherUserData> CipherUserData => Set<CipherUserData>();
    public DbSet<Organization> Organizations => Set<Organization>();
    public DbSet<OrgUser> OrgUsers => Set<OrgUser>();
    public DbSet<Collection> Collections => Set<Collection>();
    public DbSet<CollectionCipher> CollectionCiphers => Set<CollectionCipher>();
    public DbSet<CollectionUser> CollectionUsers => Set<CollectionUser>();
    public DbSet<Event> Events => Set<Event>();
    public DbSet<ServerOption> Options => Set<ServerOption>();
    public DbSet<AccessHistory> AccessHistory => Set<AccessHistory>();
    public DbSet<MemberExit> MemberExits => Set<MemberExit>();
    public DbSet<ExitMark> ExitMarks => Set<ExitMark>();

    protected override void OnModelCreating(ModelBuilder b)
    {
        b.Entity<User>().HasIndex(u => u.Email).IsUnique();
        b.Entity<Invitation>().HasIndex(i => i.Email);
        b.Entity<Device>().HasIndex(d => new { d.UserId, d.Identifier });
        b.Entity<Folder>().HasIndex(f => f.UserId);
        b.Entity<Cipher>().HasIndex(c => c.UserId);
        b.Entity<Cipher>().HasIndex(c => c.OrganizationId);
        b.Entity<CipherUserData>().HasKey(x => new { x.CipherId, x.UserId });
        b.Entity<OrgUser>().HasIndex(o => new { o.OrganizationId, o.Email }).IsUnique();
        b.Entity<OrgUser>().HasIndex(o => o.UserId);
        b.Entity<CollectionCipher>().HasKey(x => new { x.CollectionId, x.CipherId });
        b.Entity<CollectionUser>().HasKey(x => new { x.CollectionId, x.OrgUserId });
        // A collection is written (or deleted) only while its kind tag is still the one read with it: two decisions on its
        // kind sent at once are never both kept (the second is told the collection changed meanwhile). Nothing changes
        // in the tables.
        b.Entity<Collection>().Property(c => c.KindTag).IsConcurrencyToken();
        b.Entity<Event>().HasIndex(e => e.Date);
        b.Entity<Event>().HasIndex(e => new { e.UserId, e.Date });
        b.Entity<AccessHistory>().HasIndex(h => new { h.OrgUserId, h.CollectionId });
        b.Entity<AccessHistory>().HasIndex(h => h.OrganizationId);
        b.Entity<MemberExit>().HasKey(x => new { x.OrganizationId, x.OrgUserId });
        b.Entity<ExitMark>().HasKey(x => new { x.OrganizationId, x.OrgUserId, x.CipherId });

        // Every date is UTC, and is read back as UTC: the apps want "...Z" (SQLite would forget the kind).
        var utc = new Microsoft.EntityFrameworkCore.Storage.ValueConversion.ValueConverter<DateTime, DateTime>(
            v => v.Kind == DateTimeKind.Utc ? v : v.ToUniversalTime(), v => DateTime.SpecifyKind(v, DateTimeKind.Utc));
        var utcNullable = new Microsoft.EntityFrameworkCore.Storage.ValueConversion.ValueConverter<DateTime?, DateTime?>(
            v => v == null ? null : v.Value.Kind == DateTimeKind.Utc ? v : v.Value.ToUniversalTime(), v => v == null ? null : DateTime.SpecifyKind(v.Value, DateTimeKind.Utc));
        foreach (var entity in b.Model.GetEntityTypes())
            foreach (var p in entity.GetProperties())
            {
                if (p.ClrType == typeof(DateTime)) p.SetValueConverter(utc);
                else if (p.ClrType == typeof(DateTime?)) p.SetValueConverter(utcNullable);
            }
    }
}
