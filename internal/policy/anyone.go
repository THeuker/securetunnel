package policy

import (
	cedar "github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"
	xast "github.com/cedar-policy/cedar-go/x/exp/ast"
	"github.com/cedar-policy/cedar-go/x/exp/eval"
)

// RefusesEveryone reports whether req to the named resource is refused
// whoever signs in, so that asking them to sign in is pointless. It is
// false whenever that could depend on the user: Authorize decides then.
// network says that the client's address is what stands in the way.
func (e *Engine) RefusesEveryone(resource string, req Request) (refused, network bool) {
	r, ok := e.resources[resource]
	if !ok {
		return false, false
	}
	entities := types.EntityMap{}
	env := eval.Env{
		Entities:  entities,
		Principal: eval.Variable("principal"),
		Action:    actionAccess,
		Resource:  addResource(entities, r),
	}
	context := contextOf(req)
	env.Context = types.NewRecord(context)
	if !e.refusesEveryone(env) {
		return false, false
	}
	context["ip"] = eval.Variable("ip")
	env.Context = types.NewRecord(context)
	return true, !e.refusesEveryone(env)
}

func (e *Engine) refusesEveryone(env eval.Env) bool {
	permitted := false
	for _, p := range e.set.All() {
		switch o := outcomesOf(env, (*xast.Policy)(p.AST())); {
		case p.Effect() == cedar.Forbid && o == isTrue:
			return true
		case p.Effect() == cedar.Permit && o&isTrue != 0:
			permitted = true
		}
	}
	return !permitted
}

// outcomes is the set of results an expression can have, over all users.
type outcomes uint8

const (
	isTrue outcomes = 1 << iota
	isFalse
	isError // Cedar skips a policy whose condition fails

	unknown = isTrue | isFalse
)

// outcomesOf returns whether a policy can apply to a user.
func outcomesOf(env eval.Env, p *xast.Policy) outcomes {
	scope := *p
	scope.Conditions = nil
	if _, applies := eval.PartialPolicy(env, &scope); !applies {
		return isFalse // another action or resource
	}
	out := isTrue
	switch s := p.Principal.(type) {
	case xast.ScopeTypeAll:
	case xast.ScopeTypeIs:
		out = typeIs(s.Type)
	case xast.ScopeTypeIsIn:
		if out = typeIs(s.Type); out == isTrue {
			out = unknown
		}
	case xast.ScopeTypeEq:
		if out = typeIs(s.Entity.Type); out == isTrue {
			out = unknown
		}
	default:
		out = unknown
	}
	for _, c := range p.Conditions {
		o := evaluate(env, c.Body)
		if c.Condition == xast.ConditionUnless {
			o = not(o)
		}
		out = and(out, o)
	}
	return out
}

// evaluate returns the results a condition can have. Parts that do not
// mention the user are evaluated for real.
func evaluate(env eval.Env, n xast.IsNode) outcomes {
	switch v := n.(type) {
	case xast.NodeTypeAnd:
		return and(evaluate(env, v.Left), evaluate(env, v.Right))
	case xast.NodeTypeOr:
		return not(and(not(evaluate(env, v.Left)), not(evaluate(env, v.Right))))
	case xast.NodeTypeNot:
		return not(evaluate(env, v.Arg))
	case xast.NodeTypeIfThenElse:
		c := evaluate(env, v.If)
		out := c & isError
		if c&isTrue != 0 {
			out |= evaluate(env, v.Then)
		}
		if c&isFalse != 0 {
			out |= evaluate(env, v.Else)
		}
		return out
	case xast.NodeTypeIs:
		if isPrincipal(v.Left) {
			return typeIs(v.EntityType)
		}
	case xast.NodeTypeIsIn:
		if isPrincipal(v.Left) && typeIs(v.EntityType) == isFalse {
			return isFalse
		}
	}
	p, applies := eval.PartialPolicy(env, &xast.Policy{
		Effect: xast.EffectPermit, Principal: xast.ScopeTypeAll{}, Action: xast.ScopeTypeAll{}, Resource: xast.ScopeTypeAll{},
		Conditions: []xast.ConditionType{{Condition: xast.ConditionWhen, Body: n}},
	})
	switch {
	case !applies:
		return isFalse
	case len(p.Conditions) == 0:
		return isTrue
	case cannotFail(n):
		return unknown
	}
	return unknown | isError
}

// and is Cedar's &&, which looks at b only when a is true.
func and(a, b outcomes) outcomes {
	out := a &^ isTrue
	if a&isTrue != 0 {
		out |= b
	}
	return out
}

func not(o outcomes) outcomes {
	out := o & isError
	if o&isTrue != 0 {
		out |= isFalse
	}
	if o&isFalse != 0 {
		out |= isTrue
	}
	return out
}

// typeIs is whether someone who signs in, always a User, has type t.
func typeIs(t types.EntityType) outcomes {
	if t == typeUser {
		return isTrue
	}
	return isFalse
}

func isPrincipal(n xast.IsNode) bool {
	v, ok := n.(xast.NodeTypeVariable)
	return ok && v.Name == "principal"
}

// cannotFail knows the expressions that a validated policy evaluates
// without an error. Arithmetic can overflow and functions can refuse their
// input.
func cannotFail(nodes ...xast.IsNode) bool {
	for _, n := range nodes {
		ok := false
		switch v := n.(type) {
		case xast.NodeTypeVariable, xast.NodeValue:
			ok = true
		case xast.NodeTypeAccess:
			ok = cannotFail(v.Arg)
		case xast.NodeTypeHas:
			ok = cannotFail(v.Arg)
		case xast.NodeTypeLike:
			ok = cannotFail(v.Arg)
		case xast.NodeTypeIs:
			ok = cannotFail(v.Left)
		case xast.NodeTypeIsIn:
			ok = cannotFail(v.Left, v.Entity)
		case xast.NodeTypeIn:
			ok = cannotFail(v.Left, v.Right)
		case xast.NodeTypeEquals:
			ok = cannotFail(v.Left, v.Right)
		case xast.NodeTypeNotEquals:
			ok = cannotFail(v.Left, v.Right)
		case xast.NodeTypeContains:
			ok = cannotFail(v.Left, v.Right)
		case xast.NodeTypeContainsAll:
			ok = cannotFail(v.Left, v.Right)
		case xast.NodeTypeContainsAny:
			ok = cannotFail(v.Left, v.Right)
		case xast.NodeTypeSet:
			ok = cannotFail(v.Elements...)
		}
		if !ok {
			return false
		}
	}
	return true
}
