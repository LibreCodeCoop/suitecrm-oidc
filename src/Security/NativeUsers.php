<?php
// SPDX-License-Identifier: AGPL-3.0-or-later
declare(strict_types=1);
namespace LibreCode\SuiteCrmOidc\Security;
use App\Module\Users\Entity\User;
use Doctrine\ORM\EntityManagerInterface;
use LibreCode\SuiteCrmOidc\Protocol\Denied;

class NativeUsers
{
    public function __construct(private readonly EntityManagerInterface $em){}
    public function resolve(string $id): User
    {
        $repo=$this->em->getRepository(User::class);
        $u=$repo->find($id);
        if(!$u instanceof User || $u->getDeleted()!==false || strtolower((string)$u->getStatus())!=='active' || $u->getPortalOnly() || $u->getIsGroup() || $u->getUserIdentifier()==='') throw new Denied('account_denied');
        // Native login initializes the legacy session by username. Ensure the
        // native repository resolves exactly the same account, not a duplicate.
        $native=$repo->loadUserByIdentifier($u->getUserIdentifier());
        if(!$native instanceof User || $native->getId()!==$u->getId())throw new Denied('account_denied');
        return $u;
    }
}
