package scanner

import (
	"context"
	"fmt"
	"net/url"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
)

// fakeIAM implements iamAPI against an in-memory set of roles and policy
// documents, keyed by role name, so discoverIAM can be tested without
// hitting AWS.
type fakeIAM struct {
	roles            []types.Role
	inlinePolicies   map[string]map[string]string // role -> policy name -> raw JSON doc
	attachedPolicies map[string][]types.AttachedPolicy
	policyDocuments  map[string]string // policy ARN -> raw JSON doc
}

func (f *fakeIAM) ListRoles(ctx context.Context, params *iam.ListRolesInput, optFns ...func(*iam.Options)) (*iam.ListRolesOutput, error) {
	return &iam.ListRolesOutput{Roles: f.roles}, nil
}

func (f *fakeIAM) ListAttachedRolePolicies(ctx context.Context, params *iam.ListAttachedRolePoliciesInput, optFns ...func(*iam.Options)) (*iam.ListAttachedRolePoliciesOutput, error) {
	return &iam.ListAttachedRolePoliciesOutput{AttachedPolicies: f.attachedPolicies[aws.ToString(params.RoleName)]}, nil
}

func (f *fakeIAM) ListRolePolicies(ctx context.Context, params *iam.ListRolePoliciesInput, optFns ...func(*iam.Options)) (*iam.ListRolePoliciesOutput, error) {
	var names []string
	for name := range f.inlinePolicies[aws.ToString(params.RoleName)] {
		names = append(names, name)
	}
	return &iam.ListRolePoliciesOutput{PolicyNames: names}, nil
}

func (f *fakeIAM) GetRolePolicy(ctx context.Context, params *iam.GetRolePolicyInput, optFns ...func(*iam.Options)) (*iam.GetRolePolicyOutput, error) {
	doc := f.inlinePolicies[aws.ToString(params.RoleName)][aws.ToString(params.PolicyName)]
	return &iam.GetRolePolicyOutput{PolicyDocument: aws.String(url.QueryEscape(doc))}, nil
}

func (f *fakeIAM) GetPolicy(ctx context.Context, params *iam.GetPolicyInput, optFns ...func(*iam.Options)) (*iam.GetPolicyOutput, error) {
	return &iam.GetPolicyOutput{Policy: &types.Policy{
		Arn:              params.PolicyArn,
		DefaultVersionId: aws.String("v1"),
	}}, nil
}

func (f *fakeIAM) GetPolicyVersion(ctx context.Context, params *iam.GetPolicyVersionInput, optFns ...func(*iam.Options)) (*iam.GetPolicyVersionOutput, error) {
	doc := f.policyDocuments[aws.ToString(params.PolicyArn)]
	return &iam.GetPolicyVersionOutput{PolicyVersion: &types.PolicyVersion{
		VersionId: params.VersionId,
		Document:  aws.String(url.QueryEscape(doc)),
	}}, nil
}

func TestDiscoverIAM_WildcardActionViaInlinePolicy(t *testing.T) {
	fake := &fakeIAM{
		roles: []types.Role{
			{RoleName: aws.String("deploy-role"), Arn: aws.String("arn:aws:iam::123456789012:role/deploy-role")},
		},
		inlinePolicies: map[string]map[string]string{
			"deploy-role": {
				"AllowEverything": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
			},
		},
	}

	resources, err := discoverIAM(context.Background(), fake)
	if err != nil {
		t.Fatalf("discoverIAM() error = %v", err)
	}
	if len(resources) != 1 {
		t.Fatalf("got %d resources, want 1", len(resources))
	}

	r := resources[0]
	if got := r.Metadata["has_wildcard_action"]; got != true {
		t.Errorf("has_wildcard_action = %v, want true", got)
	}
	if got := r.Metadata["has_wildcard_resource"]; got != true {
		t.Errorf("has_wildcard_resource = %v, want true", got)
	}
}

// TestDiscoverIAM_NotActionGrantsEverythingExceptAFewIsDetected is the
// regression test for the gap this fix closes: a statement using NotAction
// grants every action EXCEPT the ones listed -- "almost all of IAM" behind
// what reads as a short, restrictive-looking exclusion list. A check that
// only looked for a literal Action: "*" gave this a clean bill of health.
func TestDiscoverIAM_NotActionGrantsEverythingExceptAFewIsDetected(t *testing.T) {
	fake := &fakeIAM{
		roles: []types.Role{
			{RoleName: aws.String("almost-admin"), Arn: aws.String("arn:aws:iam::123456789012:role/almost-admin")},
		},
		inlinePolicies: map[string]map[string]string{
			"almost-admin": {
				"EverythingExceptIAM": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","NotAction":["iam:*","organizations:*"],"Resource":"*"}]}`,
			},
		},
	}

	resources, err := discoverIAM(context.Background(), fake)
	if err != nil {
		t.Fatalf("discoverIAM() error = %v", err)
	}
	r := resources[0]
	if got := r.Metadata["has_wildcard_action"]; got != true {
		t.Errorf("has_wildcard_action = %v, want true (NotAction grants everything except a short list)", got)
	}
	policies, _ := r.Metadata["action_wildcard_policies"].([]string)
	if len(policies) != 1 || policies[0] != "EverythingExceptIAM" {
		t.Errorf("action_wildcard_policies = %v, want [EverythingExceptIAM]", policies)
	}
}

// TestDiscoverIAM_NotResourceGrantsEverythingExceptAFewIsDetected is the
// same gap for resources: NotResource grants access to every resource
// except the ones listed.
func TestDiscoverIAM_NotResourceGrantsEverythingExceptAFewIsDetected(t *testing.T) {
	fake := &fakeIAM{
		roles: []types.Role{
			{RoleName: aws.String("almost-everything"), Arn: aws.String("arn:aws:iam::123456789012:role/almost-everything")},
		},
		inlinePolicies: map[string]map[string]string{
			"almost-everything": {
				"ExceptOneBucket": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","NotResource":["arn:aws:s3:::one-excluded-bucket/*"]}]}`,
			},
		},
	}

	resources, err := discoverIAM(context.Background(), fake)
	if err != nil {
		t.Fatalf("discoverIAM() error = %v", err)
	}
	r := resources[0]
	if got := r.Metadata["has_wildcard_resource"]; got != true {
		t.Errorf("has_wildcard_resource = %v, want true (NotResource grants every resource except a short list)", got)
	}
}

func TestDiscoverIAM_WildcardActionViaAttachedPolicy(t *testing.T) {
	arn := "arn:aws:iam::123456789012:policy/AdminAccess"
	fake := &fakeIAM{
		roles: []types.Role{
			{RoleName: aws.String("admin-role"), Arn: aws.String("arn:aws:iam::123456789012:role/admin-role")},
		},
		attachedPolicies: map[string][]types.AttachedPolicy{
			"admin-role": {{PolicyArn: aws.String(arn), PolicyName: aws.String("AdminAccess")}},
		},
		policyDocuments: map[string]string{
			arn: `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}`,
		},
	}

	resources, err := discoverIAM(context.Background(), fake)
	if err != nil {
		t.Fatalf("discoverIAM() error = %v", err)
	}
	if len(resources) != 1 {
		t.Fatalf("got %d resources, want 1", len(resources))
	}
	if got := resources[0].Metadata["has_wildcard_action"]; got != true {
		t.Errorf("has_wildcard_action = %v, want true", got)
	}
}

func TestDiscoverIAM_ScopedPolicyNoFinding(t *testing.T) {
	fake := &fakeIAM{
		roles: []types.Role{
			{RoleName: aws.String("read-only-role"), Arn: aws.String("arn:aws:iam::123456789012:role/read-only-role")},
		},
		inlinePolicies: map[string]map[string]string{
			"read-only-role": {
				"ReadOnly": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject"],"Resource":"arn:aws:s3:::my-bucket/*"}]}`,
			},
		},
	}

	resources, err := discoverIAM(context.Background(), fake)
	if err != nil {
		t.Fatalf("discoverIAM() error = %v", err)
	}
	if len(resources) != 1 {
		t.Fatalf("got %d resources, want 1", len(resources))
	}

	r := resources[0]
	if got := r.Metadata["has_wildcard_action"]; got != false {
		t.Errorf("has_wildcard_action = %v, want false", got)
	}
	if got := r.Metadata["has_wildcard_resource"]; got != false {
		t.Errorf("has_wildcard_resource = %v, want false", got)
	}
}

func TestDiscoverIAM_PublicAssumability(t *testing.T) {
	const ownAccount = "111111111111"
	const otherAccount = "222222222222"

	tests := []struct {
		name       string
		trustDoc   string
		wantPublic bool
	}{
		{
			name:       "wildcard principal",
			trustDoc:   `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}]}`,
			wantPublic: true,
		},
		{
			name:       "wildcard AWS principal",
			trustDoc:   `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}`,
			wantPublic: true,
		},
		{
			name:       "cross-account AWS principal",
			trustDoc:   fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::%s:root"},"Action":"sts:AssumeRole"}]}`, otherAccount),
			wantPublic: true,
		},
		{
			name:       "federated principal",
			trustDoc:   `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::123456789012:saml-provider/Example"},"Action":"sts:AssumeRoleWithSAML"}]}`,
			wantPublic: true,
		},
		{
			name:       "federated null is not external",
			trustDoc:   `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com","Federated":null},"Action":"sts:AssumeRole"}]}`,
			wantPublic: false,
		},
		{
			name:       "same-account AWS principal",
			trustDoc:   fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::%s:role/other-role"},"Action":"sts:AssumeRole"}]}`, ownAccount),
			wantPublic: false,
		},
		{
			name:       "service principal",
			trustDoc:   `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}`,
			wantPublic: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			roleName := "test-role"
			fake := &fakeIAM{
				roles: []types.Role{
					{
						RoleName:                 aws.String(roleName),
						Arn:                      aws.String("arn:aws:iam::" + ownAccount + ":role/" + roleName),
						AssumeRolePolicyDocument: aws.String(url.QueryEscape(tt.trustDoc)),
					},
				},
			}

			resources, err := discoverIAM(context.Background(), fake)
			if err != nil {
				t.Fatalf("discoverIAM() error = %v", err)
			}
			if len(resources) != 1 {
				t.Fatalf("got %d resources, want 1", len(resources))
			}

			if got := resources[0].Metadata["publicly_assumable"]; got != tt.wantPublic {
				t.Errorf("publicly_assumable = %v, want %v", got, tt.wantPublic)
			}
		})
	}
}

func TestAccountIDFromARN(t *testing.T) {
	tests := []struct {
		arn  string
		want string
	}{
		{"arn:aws:iam::123456789012:role/deploy-role", "123456789012"},
		{"arn:aws:iam::123456789012:root", "123456789012"},
		{"not-an-arn", ""},
		{"", ""},
	}

	for _, tt := range tests {
		if got := accountIDFromARN(tt.arn); got != tt.want {
			t.Errorf("accountIDFromARN(%q) = %q, want %q", tt.arn, got, tt.want)
		}
	}
}

func TestDiscoverIAM_PolicyListOrderDeterministic(t *testing.T) {
	fake := &fakeIAM{
		roles: []types.Role{
			{RoleName: aws.String("multi-policy"), Arn: aws.String("arn:aws:iam::123456789012:role/multi-policy")},
		},
		inlinePolicies: map[string]map[string]string{
			"multi-policy": {
				"ZPolicy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
				"APolicy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"s3:*"}]}`,
				"MPolicy": `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
			},
		},
	}

	resources, err := discoverIAM(context.Background(), fake)
	if err != nil {
		t.Fatalf("discoverIAM() error = %v", err)
	}
	got, _ := resources[0].Metadata["action_wildcard_policies"].([]string)
	want := []string{"APolicy", "MPolicy", "ZPolicy"}
	if len(got) != len(want) {
		t.Fatalf("action_wildcard_policies = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("action_wildcard_policies[%d] = %q, want %q (full=%v)", i, got[i], want[i], got)
		}
	}
}
