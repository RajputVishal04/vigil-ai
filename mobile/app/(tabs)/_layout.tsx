import { Ionicons } from '@expo/vector-icons';
import { Redirect, Tabs } from 'expo-router';
import type { ComponentProps } from 'react';
import { Platform, Pressable, StyleSheet, Text, View } from 'react-native';

import { COLORS } from '../../constants/theme';
import { useAuth } from '../../context/AuthContext';

type IoniconName = ComponentProps<typeof Ionicons>['name'];

interface TabIconProps {
  name: IoniconName;
  color: string;
  size: number;
}

function TabIcon({ name, color, size }: TabIconProps) {
  return <Ionicons name={name} size={size} color={color} />;
}

function HeaderLogoutAction() {
  const { user, logOut } = useAuth();
  const shortEmail = user?.email ? user.email.split('@')[0] : '';

  return (
    <View style={styles.headerRight}>
      {Boolean(shortEmail) && Platform.OS === 'web' && (
        <View style={styles.userPill}>
          <Ionicons name="person-circle-outline" size={14} color={COLORS.textSecondary} />
          <Text style={styles.userPillText} numberOfLines={1}>
            {shortEmail}
          </Text>
        </View>
      )}
      <Pressable
        style={({ pressed }) => [styles.logoutButton, pressed && styles.logoutPressed]}
        onPress={() => {
          void logOut();
        }}
        accessibilityLabel="Log out"
      >
        <Ionicons name="log-out-outline" size={16} color={COLORS.textPrimary} />
        <Text style={styles.logoutText}>Logout</Text>
      </Pressable>
    </View>
  );
}

export default function TabsLayout() {
  const { user, loading } = useAuth();

  if (!loading && !user) {
    return <Redirect href="/(auth)/login" />;
  }

  return (
    <Tabs
      screenOptions={{
        headerStyle: {
          backgroundColor: COLORS.surfaceSolid,
          borderBottomColor: COLORS.border,
          borderBottomWidth: 1,
        },
        headerTintColor: COLORS.textPrimary,
        headerShadowVisible: false,
        headerTitleStyle: { fontWeight: '800', fontSize: 18 },
        headerRight: () => <HeaderLogoutAction />,
        tabBarStyle: {
          backgroundColor: COLORS.surfaceSolid,
          borderTopColor: COLORS.border,
          borderTopWidth: 1,
          height: 62,
          paddingBottom: 6,
          paddingTop: 6,
        },
        tabBarLabelStyle: {
          fontSize: 11,
          fontWeight: '600',
        },
        tabBarActiveTintColor: COLORS.accent,
        tabBarInactiveTintColor: COLORS.textMuted,
        sceneStyle: { backgroundColor: COLORS.background },
      }}
    >
      <Tabs.Screen
        name="index"
        options={{
          title: 'Threat Radar',
          tabBarLabel: 'Radar',
          tabBarIcon: ({ color, size }) => (
            <TabIcon name="pulse-outline" color={color} size={size} />
          ),
        }}
      />
      <Tabs.Screen
        name="shield"
        options={{
          title: 'Scam Shield',
          tabBarLabel: 'Scam Shield',
          tabBarIcon: ({ color, size }) => (
            <TabIcon name="shield-checkmark-outline" color={color} size={size} />
          ),
        }}
      />
      <Tabs.Screen
        name="qr"
        options={{
          title: 'QR Shield',
          tabBarLabel: 'QR Shield',
          tabBarIcon: ({ color, size }) => (
            <TabIcon name="qr-code-outline" color={color} size={size} />
          ),
        }}
      />
      <Tabs.Screen
        name="history"
        options={{
          title: 'Scan History',
          tabBarLabel: 'History',
          tabBarIcon: ({ color, size }) => (
            <TabIcon name="time-outline" color={color} size={size} />
          ),
        }}
      />
    </Tabs>
  );
}

const styles = StyleSheet.create({
  headerRight: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    marginRight: 14,
  },
  userPill: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 5,
    maxWidth: 140,
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 999,
    backgroundColor: COLORS.surfaceElevated,
    borderWidth: 1,
    borderColor: COLORS.border,
  },
  userPillText: {
    color: COLORS.textSecondary,
    fontSize: 12,
    fontWeight: '600',
  },
  logoutButton: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 5,
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 10,
    backgroundColor: COLORS.accentGlow,
    borderWidth: 1,
    borderColor: COLORS.borderStrong,
  },
  logoutPressed: {
    opacity: 0.85,
  },
  logoutText: {
    color: COLORS.textPrimary,
    fontSize: 12,
    fontWeight: '700',
  },
});
