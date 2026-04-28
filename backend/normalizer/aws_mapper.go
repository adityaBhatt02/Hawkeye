package normalizer

import (
	"time"

	"github.com/google/uuid"
	"hawkeye/collector"
)

func MapECSContainer(raw collector.RawECSContainer, accountID string) UnifiedAsset {
	name := raw.ContainerName
	if name == "" {
		name = raw.ServiceName
	}

	envVars := make([]EnvVar, len(raw.EnvVars))
	for i, kv := range raw.EnvVars {
		envVars[i] = EnvVar{
			Name:  strVal(kv.Name),
			Value: strVal(kv.Value),
		}
	}

	tags := make(map[string]string)
	for _, t := range raw.Tags {
		tags[strVal(t.Key)] = strVal(t.Value)
	}

	isRunAsRoot := raw.User == nil || *raw.User == "" || *raw.User == "root" || *raw.User == "0"
	isPrivileged := raw.Privileged != nil && *raw.Privileged

	return UnifiedAsset{
		ID:              uuid.New().String(),
		NativeID:        raw.TaskDefinitionARN + "/" + raw.ContainerName,
		Cloud:           CloudProviderAWS,
		AccountID:       accountID,
		Region:          raw.Region,
		Name:            name,
		Type:            AssetTypeCompute,
		SubType:         "ECS_SERVICE",
		IsPublic:        raw.AssignPublicIP == "ENABLED",
		IsRunning:       raw.ServiceStatus == "ACTIVE",
		Image:           raw.Image,
		ExposedPort:     int(raw.LoadBalancerPort),
		AttachedRoleARN: raw.TaskRoleARN,
		EnvVars:         envVars,
		Privileged:      isPrivileged,
		RunAsRoot:       isRunAsRoot,
		Tags:            tags,
		Findings:        []Finding{},
		CollectedAt:     time.Now().UTC(),
		RawData:         raw,
	}
}

func strVal(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
