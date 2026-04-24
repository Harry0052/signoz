package serviceaccount

type setRoleOptions struct {
	skipEscalationGuard bool
}

type SetRoleOption func(*setRoleOptions)

func WithSkipEscalationGuard() SetRoleOption {
	return func(o *setRoleOptions) {
		o.skipEscalationGuard = true
	}
}

func NewSetRoleOptions(opts ...SetRoleOption) *setRoleOptions {
	o := &setRoleOptions{
		skipEscalationGuard: false,
	}

	for _, opt := range opts {
		opt(o)
	}

	return o
}

func (o *setRoleOptions) ShouldSkipEscalationGuard() bool {
	return o.skipEscalationGuard
}
