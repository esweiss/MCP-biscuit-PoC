#!/usr/bin/env python3
"""
Biscuit Token Generator

A utility for generating Biscuit authorization tokens with customizable facts,
rules, and checks. Biscuits are bearer tokens for authorization with 
attenuation and delegation capabilities.
"""

import argparse
from datetime import datetime, timedelta
from typing import List, Optional
import biscuit_auth as biscuit


class BiscuitGenerator:
    def __init__(self, private_key: Optional[str] = None):
        if private_key:
            private_key_bytes = bytes.fromhex(private_key)
            self.private_key = biscuit.PrivateKey.from_bytes(private_key_bytes, biscuit.Algorithm.Ed25519)
            # Create keypair from the private key to get the corresponding public key
            self.keypair = biscuit.KeyPair.from_private_key(self.private_key)
            self._private_key_hex = private_key
        else:
            self.keypair = biscuit.KeyPair()
            self.private_key = self.keypair.private_key
    
    def create_basic_token(self, user_id: str, resource: str, operation: str) -> str:
        """Create a basic biscuit token with user, resource, and operation facts."""
        builder = biscuit.BiscuitBuilder()
        
        # Add basic facts using parameterized bindings to prevent Datalog injection
        builder.add_fact(biscuit.Fact('user({user_id})', {'user_id': user_id}))
        builder.add_fact(biscuit.Fact('resource({resource})', {'resource': resource}))
        builder.add_fact(biscuit.Fact('operation({operation})', {'operation': operation}))
        
        # Add a check to ensure the token is used with the correct user
        builder.add_check(biscuit.Check('check if user({user_id})', {'user_id': user_id}))
        
        token = builder.build(self.private_key)
        return token.to_base64()
    
    def create_time_limited_token(self, user_id: str, resource: str, 
                                operation: str, expires_in_hours: int = 24) -> str:
        """Create a time-limited biscuit token."""
        builder = biscuit.BiscuitBuilder()
        
        # Add basic facts using parameterized bindings
        builder.add_fact(biscuit.Fact('user({user_id})', {'user_id': user_id}))
        builder.add_fact(biscuit.Fact('resource({resource})', {'resource': resource}))
        builder.add_fact(biscuit.Fact('operation({operation})', {'operation': operation}))
        
        # Add expiration time
        expiry = datetime.now() + timedelta(hours=expires_in_hours)
        expiry_timestamp = int(expiry.timestamp())
        builder.add_fact(biscuit.Fact('expiry({expiry})', {'expiry': expiry_timestamp}))
        
        # Add checks
        builder.add_check(biscuit.Check('check if user({user_id})', {'user_id': user_id}))
        builder.add_check(biscuit.Check('check if time($time), expiry($expiry), $time <= $expiry'))
        
        token = builder.build(self.private_key)
        return token.to_base64()
    
    def create_scoped_token(self, user_id: str, resources: List[str], 
                          operations: List[str]) -> str:
        """Create a token with multiple resources and operations."""
        builder = biscuit.BiscuitBuilder()
        
        # Add user fact
        builder.add_fact(biscuit.Fact('user({user_id})', {'user_id': user_id}))
        
        # Add resource facts
        for resource in resources:
            builder.add_fact(biscuit.Fact('resource({resource})', {'resource': resource}))
        
        # Add operation facts
        for operation in operations:
            builder.add_fact(biscuit.Fact('operation({operation})', {'operation': operation}))
        
        # Add authorization rule
        builder.add_rule(biscuit.Rule(
            'allow($user, $resource, $operation) <- user($user), resource($resource), operation($operation)'
        ))
        
        # Add check to ensure proper authorization
        builder.add_check(biscuit.Check('check if allow({user_id}, $resource, $operation)', {'user_id': user_id}))
        
        token = builder.build(self.private_key)
        return token.to_base64()
    
    def create_hierarchical_token(self, user_id: str, role: str, 
                                department: str, resource: str) -> str:
        """Create a token with hierarchical permissions."""
        builder = biscuit.BiscuitBuilder()
        
        # Add identity facts
        builder.add_fact(biscuit.Fact('user({user_id})', {'user_id': user_id}))
        builder.add_fact(biscuit.Fact('role({role})', {'role': role}))
        builder.add_fact(biscuit.Fact('department({department})', {'department': department}))
        builder.add_fact(biscuit.Fact('resource({resource})', {'resource': resource}))
        
        params = {'user_id': user_id, 'resource': resource, 'department': department}
        # Add role-based rules
        if role == "admin":
            for op in ("read", "write", "delete"):
                builder.add_rule(biscuit.Rule(
                    f'allow({{user_id}}, {{resource}}, "{op}") <- '
                    'user({user_id}), role("admin"), resource({resource})',
                    {'user_id': user_id, 'resource': resource},
                ))
        elif role == "manager":
            for op in ("read", "write"):
                builder.add_rule(biscuit.Rule(
                    f'allow({{user_id}}, {{resource}}, "{op}") <- '
                    'user({user_id}), role("manager"), department({department}), resource({resource})',
                    params,
                ))
        else:
            builder.add_rule(biscuit.Rule(
                'allow({user_id}, {resource}, "read") <- '
                'user({user_id}), role("user"), resource({resource})',
                {'user_id': user_id, 'resource': resource},
            ))
        
        # Add authorization check
        builder.add_check(biscuit.Check(
            'check if allow({user_id}, {resource}, $operation)',
            {'user_id': user_id, 'resource': resource},
        ))
        
        token = builder.build(self.private_key)
        return token.to_base64()
    
    def get_public_key(self) -> str:
        """Get the public key for token verification."""
        if hasattr(self, 'keypair'):
            return self.keypair.public_key.to_bytes().hex()
        raise RuntimeError("No keypair initialized on BiscuitGenerator")
    
    def get_public_key_object(self):
        """Get the public key object for verification."""
        if hasattr(self, 'keypair'):
            return self.keypair.public_key
        raise RuntimeError("No keypair initialized on BiscuitGenerator")
    
    def create_custom_token(self, facts: List[str], rules: Optional[List[str]] = None, 
                          checks: Optional[List[str]] = None) -> str:
        """Create a biscuit token with custom facts, rules, and checks.
        
        Args:
            facts: List of fact strings (e.g., ['user("alice")', 'role("admin")'])
            rules: Optional list of rule strings (e.g., ['allow($u, $r, $o) <- user($u), resource($r), operation($o)'])
            checks: Optional list of check strings (e.g., ['check if user("alice")'])
            
        Returns:
            Base64-encoded biscuit token
        """
        builder = biscuit.BiscuitBuilder()
        
        # Add custom facts
        for fact_str in facts:
            builder.add_fact(biscuit.Fact(fact_str))
        
        # Add custom rules if provided
        if rules:
            for rule_str in rules:
                builder.add_rule(biscuit.Rule(rule_str))
        
        # Add custom checks if provided
        if checks:
            for check_str in checks:
                builder.add_check(biscuit.Check(check_str))
        
        token = builder.build(self.private_key)
        return token.to_base64()
    
    def add_mtls_attestation_block(self, token_b64: str, client_identity: str, 
                                   server_audience: str, additional_facts: Optional[List[str]] = None,
                                   public_key_hex: Optional[str] = None) -> str:
        """Add an mTLS attestation block to an existing Biscuit token.
        
        WORKAROUND: Due to limitations in fact querying across multiple blocks in biscuit-python,
        this method recreates the token with all facts in a single block to ensure proper
        fact extraction by the BiscuitParser.
        
        Args:
            token_b64: Base64-encoded existing Biscuit token
            client_identity: Client's mTLS certificate Common Name
            server_audience: Server's mTLS certificate Common Name (audience)
            additional_facts: Optional additional facts for the block
            public_key_hex: Public key for token verification (not used in current implementation)
            
        Returns:
            Base64-encoded Biscuit token with mTLS attestation facts included
        """
        try:
            # Parse the existing token to extract its facts
            if public_key_hex:
                public_key_bytes = bytes.fromhex(public_key_hex)
                public_key = biscuit.PublicKey.from_bytes(public_key_bytes, biscuit.Algorithm.Ed25519)
            elif hasattr(self, 'keypair'):
                public_key = self.keypair.public_key
            else:
                import os
                env_public_key = os.getenv('BISCUIT_PUBLIC_KEY')
                if env_public_key:
                    public_key_bytes = bytes.fromhex(env_public_key)
                    public_key = biscuit.PublicKey.from_bytes(public_key_bytes, biscuit.Algorithm.Ed25519)
                else:
                    raise Exception("No public key available for token verification")
            
            # Verify the existing token and extract facts
            verified_token = biscuit.Biscuit.from_base64(token_b64, public_key)

            import time
            authorizer = biscuit.AuthorizerBuilder(f'time({int(time.time())});').build(verified_token)
            
            # Extract existing facts using .terms (biscuit-python 0.4.0) with .data fallback
            existing_facts: List[tuple[str, object]] = []
            
            # Extract common fact types
            fact_queries = [
                ('user', 'data($u) <- user($u)'),
                ('resource', 'data($r) <- resource($r)'),
                ('operation', 'data($o) <- operation($o)'),
                ('role', 'data($role) <- role($role)'),
                ('patient_name', 'data($name) <- patient_name($name)'),
                ('database_access', 'data($db) <- database_access($db)'),
            ]
            
            for fact_type, query in fact_queries:
                try:
                    results = authorizer.query(biscuit.Rule(query))
                    for result in results:
                        if hasattr(result, 'terms') and len(result.terms) > 0:
                            existing_facts.append((fact_type, result.terms[0]))
                        elif hasattr(result, 'data') and len(result.data) > 0:
                            existing_facts.append((fact_type, result.data[0]))
                except Exception:
                    pass  # Skip facts that don't exist
            
            # Build new single-block token with parameterized facts and checks
            builder = biscuit.BiscuitBuilder()
            for fact_type, value in existing_facts:
                builder.add_fact(biscuit.Fact(f'{fact_type}({{val}})', {'val': value}))
            
            # Add mTLS attestation facts
            builder.add_fact(biscuit.Fact('mtls_client({client})', {'client': client_identity}))
            builder.add_fact(biscuit.Fact('mtls_audience({audience})', {'audience': server_audience}))
            
            # Add timestamp when attestation was created
            attestation_time = int(time.time())
            builder.add_fact(biscuit.Fact('attestation_time({ts})', {'ts': attestation_time}))
            
            # Add additional raw Datalog facts if provided
            if additional_facts:
                for fact_str in additional_facts:
                    builder.add_fact(biscuit.Fact(fact_str))
            
            # Create checks for mTLS attestation
            builder.add_check(biscuit.Check('check if mtls_client({client})', {'client': client_identity}))
            builder.add_check(biscuit.Check('check if mtls_audience({audience})', {'audience': server_audience}))
            
            new_token = builder.build(self.private_key).to_base64()
            
            return new_token
            
        except Exception as e:
            raise Exception(f"Failed to add mTLS attestation facts: {str(e)}")


def main():
    parser = argparse.ArgumentParser(description="Generate Biscuit authorization tokens")
    parser.add_argument("--user", required=True, help="User ID")
    parser.add_argument("--resource", required=True, help="Resource to access")
    parser.add_argument("--operation", default="read", help="Operation to perform")
    parser.add_argument("--type", choices=["basic", "time-limited", "scoped", "hierarchical", "custom"], 
                       default="basic", help="Type of token to generate")
    parser.add_argument("--expires-hours", type=int, default=24, 
                       help="Expiration time in hours (for time-limited tokens)")
    parser.add_argument("--resources", nargs="+", help="Multiple resources (for scoped tokens)")
    parser.add_argument("--operations", nargs="+", help="Multiple operations (for scoped tokens)")
    parser.add_argument("--role", help="User role (for hierarchical tokens)")
    parser.add_argument("--department", help="User department (for hierarchical tokens)")
    parser.add_argument("--private-key", help="Private key in hex format")
    parser.add_argument("--show-public-key", action="store_true", 
                       help="Show the public key for verification")
    parser.add_argument("--facts", nargs="+", help="Custom facts for custom tokens (e.g., 'user(\"alice\")' 'role(\"admin\")')")
    parser.add_argument("--rules", nargs="*", help="Custom rules for custom tokens (optional)")
    parser.add_argument("--checks", nargs="*", help="Custom checks for custom tokens (optional)")
    
    args = parser.parse_args()
    
    generator = BiscuitGenerator(args.private_key)
    
    if args.show_public_key:
        print(f"Public Key: {generator.get_public_key()}")
        print()
    
    if args.type == "basic":
        token = generator.create_basic_token(args.user, args.resource, args.operation)
        print(f"Basic Token: {token}")
    
    elif args.type == "time-limited":
        token = generator.create_time_limited_token(
            args.user, args.resource, args.operation, args.expires_hours)
        print(f"Time-Limited Token: {token}")
    
    elif args.type == "scoped":
        resources = args.resources or [args.resource]
        operations = args.operations or [args.operation]
        token = generator.create_scoped_token(args.user, resources, operations)
        print(f"Scoped Token: {token}")
    
    elif args.type == "hierarchical":
        if not args.role or not args.department:
            print("Error: --role and --department are required for hierarchical tokens")
            return 1
        token = generator.create_hierarchical_token(
            args.user, args.role, args.department, args.resource)
        print(f"Hierarchical Token: {token}")
    
    elif args.type == "custom":
        if not args.facts:
            print("Error: --facts is required for custom tokens")
            return 1
        token = generator.create_custom_token(
            args.facts, args.rules, args.checks)
        print(f"Custom Token: {token}")
    
    return 0


if __name__ == "__main__":
    exit(main())