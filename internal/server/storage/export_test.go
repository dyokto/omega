package storage

// SetPolicySetHookForTest makes PolicySet call hook with "before-list"
// and "after-list" around each read of the policies.
func (s *Store) SetPolicySetHookForTest(hook func(stage string)) { s.policySetTestHook = hook }
