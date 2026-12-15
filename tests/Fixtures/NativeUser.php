<?php
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Tests\Fixtures;
use Symfony\Component\Security\Core\User\UserInterface;
/** Explicit substitute for the SuiteCRM ORM user in framework-only tests. */
final class NativeUser implements UserInterface
{
    public function __construct(private readonly bool $mfa=false,private readonly string $id='native-id',private readonly bool $admin=false){}
    public function getId(): string{return $this->id;}
    public function getUserIdentifier(): string{return 'native-user';}
    public function getRoles(): array{return $this->admin?['ROLE_USER','ROLE_ADMIN']:['ROLE_USER'];}
    public function getIsAdmin(): ?bool{return $this->admin;}
    public function eraseCredentials(): void{}
    public function isTotpAuthenticationEnabled(): bool{return $this->mfa;}
}
